"""apigw-lambda-custom-integration-event-is-the-request-body."""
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

CHECK = "apigw-lambda-custom-integration-event-is-the-request-body"
GROUP = "custom-integration-event"
SERVICES = ["apigateway", "lambda"]

_SOURCE = """
def handler(event, context):
    return {"seen": event, "kind": type(event).__name__}
"""

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}

_OBJECT_BODY = {"order": {"id": "A-17", "lines": [{"sku": "w1", "qty": 3}]}, "note": "café",
                "flag": True, "missing": None}
_ARRAY_BODY = [1, "two", {"three": 3}, None]


def _gone(fn, *codes: str):
    """A cleanup running ``fn``; only the resource's own not-found codes mean it is already gone."""

    def undo() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return undo


def _drop_api(ag, api_id: str) -> None:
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


def _zip(source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("app.py", source)
    return buf.getvalue()


def _make_function(ctx, iam, lam, name: str) -> str:
    """A python3.13 function under a role with no policies, so it writes no logs."""
    role = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(_TRUST),
                           Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_gone(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    for attempt in range(10):
        try:
            arn = lam.create_function(
                FunctionName=name, Runtime="python3.13", Handler="app.handler", Role=role,
                Code={"ZipFile": _zip(_SOURCE)}, Timeout=10, Tags={"sim2real": CHECK},
            )["FunctionArn"]
            break
        except ClientError as exc:
            # A new role is not assumable by Lambda until IAM has propagated it.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(_gone(lambda: lam.delete_function(FunctionName=name),
                         "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(FunctionName=name,
                                              WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return arn


def _signed_post(ctx, url: str, payload: bytes):
    """POST signed for execute-api; returns (status, body text) and never raises on a 4xx/5xx."""
    env = ctx.subprocess_env()
    creds = Credentials(env["AWS_ACCESS_KEY_ID"], env["AWS_SECRET_ACCESS_KEY"],
                        env.get("AWS_SESSION_TOKEN"))
    req = AWSRequest(method="POST", url=url, data=payload,
                     headers={"Content-Type": "application/json"})
    SigV4Auth(creds, "execute-api", ctx.region).add_auth(req)
    out = urllib.request.Request(url, data=payload, method="POST", headers=dict(req.headers.items()))
    try:
        with urllib.request.urlopen(out, timeout=30, context=_tls(ctx)) as resp:
            return resp.status, resp.read().decode("utf-8")
    except urllib.error.HTTPError as err:
        return err.code, err.read().decode("utf-8")


def _tls(ctx):
    """The TLS context ``ctx.http_verify`` asks for."""
    verify = ctx.http_verify
    if verify is False:
        unverified = ssl.create_default_context()
        unverified.check_hostname = False
        unverified.verify_mode = ssl.CERT_NONE
        return unverified
    if isinstance(verify, str):
        return ssl.create_default_context(cafile=verify)
    return ssl.create_default_context()


def _first_ok(ctx, url: str, payload: bytes):
    """Send until the new stage and its invoke grant serve a 200, at most 12 attempts."""
    last = None
    for attempt in range(12):
        try:
            last = _signed_post(ctx, url, payload)
        except urllib.error.URLError as err:
            last = ("unreachable", str(err))
        if last[0] == 200:
            return last
        time.sleep(min(2 ** attempt, 15))
    raise AssertionError(f"the stage never answered 200; last answer {last!r}")


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """With a non-proxy Lambda integration and no mapping template, the function's event is the
    request body itself: a JSON object and a JSON array each arrive unchanged, with nothing added.
    """
    ag = ctx.client("apigateway")
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-xsvc-body-")

    fn_arn = _make_function(ctx, iam, lam, name)

    api_id = ag.create_rest_api(name=name, description="sim2real custom integration body",
                                endpointConfiguration={"types": ["REGIONAL"]},
                                tags={"sim2real": CHECK})["id"]
    ctx.on_cleanup(lambda: _drop_api(ag, api_id))
    root = next(r["id"] for r in ag.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    res = ag.create_resource(restApiId=api_id, parentId=root, pathPart="intake")["id"]
    ag.put_method(restApiId=api_id, resourceId=res, httpMethod="POST",
                  authorizationType="AWS_IAM")
    ag.put_integration(
        restApiId=api_id, resourceId=res, httpMethod="POST", type="AWS",
        integrationHttpMethod="POST", passthroughBehavior="WHEN_NO_MATCH",
        uri=f"arn:aws:apigateway:{ctx.region}:lambda:path/2015-03-31/functions/{fn_arn}/invocations",
    )
    ag.put_method_response(restApiId=api_id, resourceId=res, httpMethod="POST", statusCode="200")
    ag.put_integration_response(restApiId=api_id, resourceId=res, httpMethod="POST",
                                statusCode="200", selectionPattern="")
    lam.add_permission(
        FunctionName=name, StatementId="apigw-intake", Action="lambda:InvokeFunction",
        Principal="apigateway.amazonaws.com",
        SourceArn=f"arn:aws:execute-api:{ctx.region}:{ctx.account}:{api_id}/*/POST/intake",
    )
    ag.create_deployment(restApiId=api_id, stageName="live")
    url = f"{ctx.api_url(api_id, 'live')}/intake"

    _status, text = _first_ok(ctx, url, json.dumps(_OBJECT_BODY).encode("utf-8"))
    got = json.loads(text)
    assert got == {"seen": _OBJECT_BODY, "kind": "dict"}, (
        f"an object body should be the whole event; the function saw {got!r}"
    )

    status, text = _signed_post(ctx, url, json.dumps(_ARRAY_BODY).encode("utf-8"))
    assert status == 200, f"an array body should be served with 200, got {status}: {text[:300]!r}"
    got = json.loads(text)
    assert got == {"seen": _ARRAY_BODY, "kind": "list"}, (
        f"an array body should arrive as the event, a list; the function saw {got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
