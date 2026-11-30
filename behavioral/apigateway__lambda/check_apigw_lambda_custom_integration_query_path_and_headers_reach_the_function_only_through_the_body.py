"""apigw-lambda-custom-integration-query-path-and-headers-reach-the-function-only-through-the-body."""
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

CHECK = "apigw-lambda-custom-integration-query-path-and-headers-reach-the-function-only-through-the-body"
GROUP = "custom-integration-event"
SERVICES = ["apigateway", "lambda"]

_SOURCE = """
import json

def handler(event, context):
    return {"event": json.dumps(event, sort_keys=True)}
"""

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}

_ITEM = "bolt-42"
_QUERY = "colour"
_HEADER = "trace-7f3a"
_TEMPLATE = ('{"item": "$input.params(\'item\')", "q": "$input.params(\'q\')", '
             '"probe": "$input.params(\'X-Probe\')"}')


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


def _package(source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("app.py", source)
    return buf.getvalue()


def _function(ctx, iam, lam, name: str) -> str:
    """A python3.13 function under a role with no policies, so it writes no logs."""
    role = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(_TRUST),
                           Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_gone(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    for attempt in range(10):
        try:
            arn = lam.create_function(
                FunctionName=name, Runtime="python3.13", Handler="app.handler", Role=role,
                Code={"ZipFile": _package(_SOURCE)}, Timeout=10, Tags={"sim2real": CHECK},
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


def _tls(ctx):
    """The TLS context ``ctx.http_verify`` asks for."""
    verify = ctx.http_verify
    if verify is False:
        loose = ssl.create_default_context()
        loose.check_hostname = False
        loose.verify_mode = ssl.CERT_NONE
        return loose
    if isinstance(verify, str):
        return ssl.create_default_context(cafile=verify)
    return ssl.create_default_context()


def _signed_get(ctx, url: str):
    """GET signed for execute-api with the X-Probe header; (status, text), a 4xx/5xx included."""
    env = ctx.subprocess_env()
    creds = Credentials(env["AWS_ACCESS_KEY_ID"], env["AWS_SECRET_ACCESS_KEY"],
                        env.get("AWS_SESSION_TOKEN"))
    req = AWSRequest(method="GET", url=url, headers={"X-Probe": _HEADER})
    SigV4Auth(creds, "execute-api", ctx.region).add_auth(req)
    out = urllib.request.Request(url, method="GET", headers=dict(req.headers.items()))
    try:
        with urllib.request.urlopen(out, timeout=30, context=_tls(ctx)) as resp:
            return resp.status, resp.read().decode("utf-8")
    except urllib.error.HTTPError as err:
        return err.code, err.read().decode("utf-8")


def _event_when(ctx, url: str, done, what: str) -> dict:
    """The event the function reports, once ``done(event)`` holds; at most 12 attempts."""
    last = None
    for attempt in range(12):
        try:
            last = _signed_get(ctx, url)
        except urllib.error.URLError as err:
            last = ("unreachable", str(err))
        if last[0] == 200:
            event = json.loads(json.loads(last[1])["event"])
            if done(event):
                return event
        time.sleep(min(2 ** attempt, 15))
    raise AssertionError(f"waited for {what}; last answer {last!r}")


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A non-proxy Lambda integration invokes with the body only: a GET's path, query and headers
    reach the function only once a request mapping template writes them into the body.
    """
    ag = ctx.client("apigateway")
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-xsvc-params-")

    fn_arn = _function(ctx, iam, lam, name)

    api_id = ag.create_rest_api(name=name, description="sim2real custom integration params",
                                endpointConfiguration={"types": ["REGIONAL"]},
                                tags={"sim2real": CHECK})["id"]
    ctx.on_cleanup(lambda: _drop_api(ag, api_id))
    root = next(r["id"] for r in ag.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    parts = ag.create_resource(restApiId=api_id, parentId=root, pathPart="parts")["id"]
    item = ag.create_resource(restApiId=api_id, parentId=parts, pathPart="{item}")["id"]
    ag.put_method(restApiId=api_id, resourceId=item, httpMethod="GET", authorizationType="AWS_IAM",
                  requestParameters={"method.request.path.item": True})
    uri = f"arn:aws:apigateway:{ctx.region}:lambda:path/2015-03-31/functions/{fn_arn}/invocations"

    def integrate(**templates) -> None:
        ag.put_integration(restApiId=api_id, resourceId=item, httpMethod="GET", type="AWS",
                           integrationHttpMethod="POST", passthroughBehavior="WHEN_NO_MATCH",
                           uri=uri, **templates)
        ag.put_integration_response(restApiId=api_id, resourceId=item, httpMethod="GET",
                                    statusCode="200", selectionPattern="")

    ag.put_method_response(restApiId=api_id, resourceId=item, httpMethod="GET", statusCode="200")
    integrate()
    lam.add_permission(
        FunctionName=name, StatementId="apigw-parts", Action="lambda:InvokeFunction",
        Principal="apigateway.amazonaws.com",
        SourceArn=f"arn:aws:execute-api:{ctx.region}:{ctx.account}:{api_id}/*/GET/parts/*",
    )
    ag.create_deployment(restApiId=api_id, stageName="live")
    url = f"{ctx.api_url(api_id, 'live')}/parts/{_ITEM}?q={_QUERY}"

    bare = _event_when(ctx, url, lambda e: True, "the first deployment to serve the function")
    assert bare == {}, (
        f"with no template a bodiless GET should invoke with an empty event, got {bare!r}"
    )

    integrate(requestTemplates={"application/json": _TEMPLATE})
    ag.create_deployment(restApiId=api_id, stageName="live")
    want = {"item": _ITEM, "q": _QUERY, "probe": _HEADER}
    mapped = _event_when(ctx, url, lambda e: e != {}, "the templated deployment to take effect")
    assert mapped == want, (
        f"the template should write path, query and header into the event {want!r}, got {mapped!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
