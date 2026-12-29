"""http-api-response-mapping-request-header-source-rejected-response-header-joined."""
from __future__ import annotations

import http.client
import io
import json
import ssl
import time
import zipfile
from urllib.parse import urlsplit

from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "http-api-response-mapping-request-header-source-rejected-response-header-joined"
GROUP = "parameter-mapping"
SERVICES = ["apigatewayv2"]

_TAG = {"sim2real": "response-mapping-source"}

# Answers with one header name carried on two lines.
_TWO_LINES = """
def handler(event, context):
    return {"statusCode": 200, "multiValueHeaders": {"x-from-fn": ["red", "blue"]},
            "body": "ok"}
"""

_LAMBDA_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
})


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; an unexpected success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _ssl_context(verify):
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _zip(source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("lines.py", source)
    return buf.getvalue()


def _create_function(lam, name: str, role_arn: str) -> str:
    """Create the function, retrying while the new role is not yet assumable by Lambda."""
    delay = 1.0
    for attempt in range(10):
        try:
            return lam.create_function(
                FunctionName=name, Runtime="python3.13", Role=role_arn,
                Handler="lines.handler", Code={"ZipFile": _zip(_TWO_LINES)},
                Timeout=10, MemorySize=128, Tags=_TAG,
            )["FunctionArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(delay)  # IAM role propagation exposes no condition to poll
            delay = min(delay * 2, 8.0)
    raise AssertionError("unreachable")


def _signed_get(ctx, url: str):
    """(status, [(lower name, value)], body) of one SigV4-signed GET."""
    env = ctx.subprocess_env()
    creds = Credentials(env["AWS_ACCESS_KEY_ID"], env["AWS_SECRET_ACCESS_KEY"],
                        env.get("AWS_SESSION_TOKEN"))
    req = AWSRequest(method="GET", url=url)
    SigV4Auth(creds, "execute-api", ctx.region).add_auth(req)
    parts = urlsplit(url)
    if parts.scheme == "https":
        conn = http.client.HTTPSConnection(parts.netloc, timeout=20,
                                           context=_ssl_context(ctx.http_verify))
    else:
        conn = http.client.HTTPConnection(parts.netloc, timeout=20)
    try:
        conn.request("GET", parts.path or "/", headers=dict(req.headers))
        resp = conn.getresponse()
        lines = [(k.lower(), v) for k, v in resp.getheaders()]
        return resp.status, lines, resp.read().decode("utf-8", "replace")
    finally:
        conn.close()


def _get_until(ctx, url: str, ready, what: str):
    """GET until ``ready(lines)`` holds on a 200; auto-deploy publishes each change shortly after."""
    left = ctx.time_left()
    budget = 120.0 if left is None else max(10.0, min(120.0, left - 60.0))
    deadline = time.monotonic() + budget
    last = (None, [], "")
    while True:
        try:
            last = _signed_get(ctx, url)
        except (OSError, http.client.HTTPException) as exc:
            last = (None, [], repr(exc))
        if last[0] == 200 and ready(last[1]):
            return last[1]
        if last[0] not in (None, 200, 403, 404, 500, 503) or time.monotonic() > deadline:
            raise AssertionError(f"waiting for {what}: GET answered {last[0]!r} with headers "
                                 f"{last[1]!r}: {last[2][:300]!r}")
        time.sleep(2)


def _values(lines, name: str) -> list[str]:
    return [v for k, v in lines if k == name]


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:control", "plane:data")
def run(ctx) -> None:
    """A response mapping may not read a request header, and the refusal leaves the route unchanged;
    a response-header source is accepted and serves the backend's repeated lines comma-joined.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/http-api-parameter-mapping.html
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    agw = ctx.client("apigatewayv2")

    role_name = ctx.unique_name("sim2real-rms-role-")
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=_LAMBDA_TRUST,
        Tags=[{"Key": k, "Value": v} for k, v in _TAG.items()],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=role_name: iam.delete_role(RoleName=n), "NoSuchEntity"))

    fn_name = ctx.unique_name("sim2real-rms-fn-")
    fn_arn = _create_function(lam, fn_name, role_arn)
    ctx.on_cleanup(_teardown(lambda n=fn_name: lam.delete_function(FunctionName=n),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn_name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    api = agw.create_api(Name=ctx.unique_name("sim2real-rms-api-"), ProtocolType="HTTP", Tags=_TAG)
    api_id = api["ApiId"]
    ctx.on_cleanup(_teardown(lambda a=api_id: agw.delete_api(ApiId=a), "NotFoundException"))

    integration_id = agw.create_integration(
        ApiId=api_id, IntegrationType="AWS_PROXY", IntegrationUri=fn_arn,
        PayloadFormatVersion="1.0",
    )["IntegrationId"]
    agw.create_route(ApiId=api_id, RouteKey="GET /lines", AuthorizationType="AWS_IAM",
                     Target=f"integrations/{integration_id}")
    agw.create_stage(ApiId=api_id, StageName="$default", AutoDeploy=True)
    lam.add_permission(
        FunctionName=fn_name, StatementId="gateway-invoke", Action="lambda:InvokeFunction",
        Principal="apigateway.amazonaws.com",
        SourceArn=f"arn:aws:execute-api:{ctx.region}:{ctx.account}:{api_id}/*/*/lines",
    )
    url = f"{ctx.stage_url(api['ApiEndpoint'], '$default')}/lines"

    unmapped = _get_until(ctx, url, lambda lines: True, "the route to serve")
    assert _values(unmapped, "x-from-fn") == ["red", "blue"], (
        f"the client must see both x-from-fn lines in order, got {_values(unmapped, 'x-from-fn')!r}")

    request_source = "$request.header.x-in"
    code, message = _refusal(lambda: agw.update_integration(
        ApiId=api_id, IntegrationId=integration_id,
        ResponseParameters={"200": {"append:header.x-echo": request_source}},
    ))
    expected = ("Invalid mapping expression specified: Validation Result: warnings : [], errors : "
                f"[Request mappings in Response Parameters are prohibited: {request_source}]")
    assert (code, message) == ("BadRequestException", expected), (
        f"a response mapping reading $request.header was answered {code!r}: {message!r}")

    after_refusal = agw.get_integration(ApiId=api_id, IntegrationId=integration_id)
    assert "ResponseParameters" not in after_refusal, (
        f"the refused update stored {after_refusal.get('ResponseParameters')!r}")
    unchanged = _get_until(ctx, url, lambda lines: True, "the route after the refusal")
    assert _values(unchanged, "x-echo") == [], (
        f"the refused mapping reached the response: x-echo {_values(unchanged, 'x-echo')!r}")

    accepted = {"200": {"append:header.x-echo": "$response.header.x-from-fn"}}
    agw.update_integration(ApiId=api_id, IntegrationId=integration_id, ResponseParameters=accepted)
    stored = agw.get_integration(ApiId=api_id, IntegrationId=integration_id)
    assert stored.get("ResponseParameters") == accepted, (
        f"GetIntegration read the response mapping back as {stored.get('ResponseParameters')!r}")

    mapped = _get_until(ctx, url, lambda lines: bool(_values(lines, "x-echo")),
                        "the response mapping to be served")
    assert _values(mapped, "x-echo") == ["red,blue"], (
        f"the header mapped from two x-from-fn lines was served as {_values(mapped, 'x-echo')!r}, "
        f"not one comma-joined 'red,blue'")
    assert _values(mapped, "x-from-fn") == ["red", "blue"], (
        f"the mapping must leave the backend's own lines alone, got {_values(mapped, 'x-from-fn')!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
