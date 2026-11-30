"""apigw-lambda-custom-integration-non-json-body-rejected."""
from __future__ import annotations

import io
import json
import ssl
import time
import urllib.error
import urllib.request
import zipfile

from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "apigw-lambda-custom-integration-non-json-body-rejected"
GROUP = "custom-integration-event"
SERVICES = ["apigateway", "lambda"]

_SOURCE = """
def handler(event, context):
    return {"ran": True, "got": event}
"""

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}

_PLAIN = "pallet count is nine"
_WRAP = '{"text": "$util.escapeJavaScript($input.body)"}'


def _cleanup_of(fn, *codes: str):
    """A cleanup running ``fn``; only the resource's own not-found codes mean it is already gone."""

    def undo() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return undo


def _remove_api(ag, api_id: str) -> None:
    """DeleteRestApi is rate limited per account, so a throttled delete backs off and tries again."""
    for attempt in range(8):
        try:
            ag.delete_rest_api(restApiId=api_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NotFoundException":
                return
            if code != "TooManyRequestsException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 20))


def _bundle(source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("app.py", source)
    return buf.getvalue()


def _tls(ctx):
    """The TLS context ``ctx.http_verify`` asks for."""
    verify = ctx.http_verify
    if verify is False:
        open_ctx = ssl.create_default_context()
        open_ctx.check_hostname = False
        open_ctx.verify_mode = ssl.CERT_NONE
        return open_ctx
    if isinstance(verify, str):
        return ssl.create_default_context(cafile=verify)
    return ssl.create_default_context()


def _send(ctx, url: str, body: str, content_type: str):
    """A signed execute-api POST; (status, lower-cased headers, text), a 4xx/5xx included."""
    env = ctx.subprocess_env()
    creds = Credentials(env["AWS_ACCESS_KEY_ID"], env["AWS_SECRET_ACCESS_KEY"],
                        env.get("AWS_SESSION_TOKEN"))
    data = body.encode("utf-8")
    req = AWSRequest(method="POST", url=url, data=data, headers={"Content-Type": content_type})
    SigV4Auth(creds, "execute-api", ctx.region).add_auth(req)
    out = urllib.request.Request(url, data=data, method="POST", headers=dict(req.headers.items()))
    try:
        with urllib.request.urlopen(out, timeout=30, context=_tls(ctx)) as resp:
            return resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read().decode()
    except urllib.error.HTTPError as err:
        return err.code, {k.lower(): v for k, v in err.headers.items()}, err.read().decode()


def _await(ctx, url: str, body: str, content_type: str, done, what: str):
    """Repeat the POST until ``done(answer)``; at most 12 attempts with backoff."""
    last = None
    for attempt in range(12):
        try:
            last = _send(ctx, url, body, content_type)
        except urllib.error.URLError as err:
            last = ("unreachable", {}, str(err))
        if done(last):
            return last
        time.sleep(min(2 ** attempt, 15))
    raise AssertionError(f"waited for {what}; last answer {last!r}")


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A non-proxy Lambda integration passes an unmapped body through as the invoke payload, so a
    plain-text body is refused with 400 before the function runs; a template wrapping it serves.
    """
    ag = ctx.client("apigateway")
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-xsvc-text-")

    role = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(_TRUST),
                           Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_cleanup_of(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    for attempt in range(10):
        try:
            fn_arn = lam.create_function(
                FunctionName=name, Runtime="python3.13", Handler="app.handler", Role=role,
                Code={"ZipFile": _bundle(_SOURCE)}, Timeout=10, Tags={"sim2real": CHECK},
            )["FunctionArn"]
            break
        except ClientError as exc:
            # A new role is not assumable by Lambda until IAM has propagated it.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(_cleanup_of(lambda: lam.delete_function(FunctionName=name),
                               "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(FunctionName=name,
                                              WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    api_id = ag.create_rest_api(name=name, description="sim2real non-json body",
                                endpointConfiguration={"types": ["REGIONAL"]},
                                tags={"sim2real": CHECK})["id"]
    ctx.on_cleanup(lambda: _remove_api(ag, api_id))
    root = next(r["id"] for r in ag.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    rid = ag.create_resource(restApiId=api_id, parentId=root, pathPart="notes")["id"]
    ag.put_method(restApiId=api_id, resourceId=rid, httpMethod="POST", authorizationType="AWS_IAM")
    uri = f"arn:aws:apigateway:{ctx.region}:lambda:path/2015-03-31/functions/{fn_arn}/invocations"

    def integrate(**templates) -> None:
        ag.put_integration(restApiId=api_id, resourceId=rid, httpMethod="POST", type="AWS",
                           integrationHttpMethod="POST", passthroughBehavior="WHEN_NO_MATCH",
                           uri=uri, **templates)
        ag.put_integration_response(restApiId=api_id, resourceId=rid, httpMethod="POST",
                                    statusCode="200", selectionPattern="")

    ag.put_method_response(restApiId=api_id, resourceId=rid, httpMethod="POST", statusCode="200")
    integrate()
    lam.add_permission(
        FunctionName=name, StatementId="apigw-notes", Action="lambda:InvokeFunction",
        Principal="apigateway.amazonaws.com",
        SourceArn=f"arn:aws:execute-api:{ctx.region}:{ctx.account}:{api_id}/*/POST/notes",
    )
    ag.create_deployment(restApiId=api_id, stageName="live")
    url = f"{ctx.api_url(api_id, 'live')}/notes"

    _s, _h, text = _await(ctx, url, '{"text": "ok"}', "application/json",
                          lambda r: r[0] == 200, "the stage to serve a JSON body")
    assert json.loads(text) == {"ran": True, "got": {"text": "ok"}}, f"JSON body gave {text!r}"

    status, headers, text = _send(ctx, url, _PLAIN, "text/plain")
    assert (status, headers.get("x-amzn-errortype")) == (400, "BadRequestException"), (
        f"a plain-text payload should be refused with 400 BadRequestException, got {status} "
        f"{headers.get('x-amzn-errortype')!r}: {text[:200]!r}"
    )
    token = _PLAIN.split()[0]
    # The parser appends a source-location suffix after the diagnostic; the diagnostic is graded.
    diagnostic, _sep, location = text.partition(r"\n at [Source: ")
    assert diagnostic == (
        '{"message": "Could not parse request body into json: Could not parse payload into json: '
        rf"Unrecognized token \'{token}\': was expecting (JSON String, Number, Array, Object or "
        r"token \'null\', \'true\' or \'false\')"
    ), f"refusal message was {text[:260]!r}"
    assert location.endswith('"}'), f"refusal body did not end as a JSON object: {text[-80:]!r}"
    assert '"ran"' not in text, f"the function's output leaked into the refusal: {text!r}"

    integrate(requestTemplates={"text/plain": _WRAP})
    ag.create_deployment(restApiId=api_id, stageName="live")
    _s, _h, text = _await(ctx, url, _PLAIN, "text/plain", lambda r: r[0] == 200,
                          "the wrapping template to take effect")
    assert json.loads(text) == {"ran": True, "got": {"text": _PLAIN}}, (
        f"with the body wrapped as JSON the function should run on it, got {text!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
