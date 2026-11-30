"""http-api-v2-event-body-is-the-raw-utf8-string-the-client-sent."""
from __future__ import annotations

import base64
import hashlib
import io
import json
import time
import zipfile

import requests
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "http-api-v2-event-body-is-the-raw-utf8-string-the-client-sent"
GROUP = "lambda-proxy-request-body"
SERVICES = ["apigatewayv2", "lambda"]

# The function reports what it received: whether the event has a body, its Python type, the
# base64 flag and a digest of the body text, so the caller can compare against what it sent.
_HANDLER = """
import hashlib
import json


def handler(event, context):
    body = event.get("body")
    report = {
        "has_body": "body" in event,
        "body_type": type(body).__name__,
        "is_base64": event.get("isBase64Encoded"),
        "body": body,
        "digest": hashlib.sha256(body.encode("utf-8")).hexdigest() if isinstance(body, str) else None,
    }
    return {"statusCode": 200, "headers": {"content-type": "application/json"},
            "body": json.dumps(report)}
"""

# Deliberately non-canonical JSON: odd spacing, keys out of order and non-ASCII text, so a
# gateway that parsed and re-serialised the document would change its bytes.
_JSON_TEXT = '{"zeta": 1,   "alpha": [3, 2, 1], "note": "café ☕"}'
_PLAIN_TEXT = "first line\nsecond line\twith a tab ü"
_FORM_TEXT = "item=caf%C3%A9&qty=2"


def _teardown(undo, *not_found: str):
    """A cleanup that runs ``undo()``; only the resource's own not-found codes are swallowed."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _package(source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", source)
    return buf.getvalue()


def _function(ctx, lam, iam, name: str) -> str:
    """A python function under an execution role this check owns; returns the function ARN."""
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    code = _package(_HANDLER)
    for attempt in range(10):
        try:
            arn = lam.create_function(
                FunctionName=name, Runtime="python3.12", Role=role_arn,
                Handler="index.handler", Code={"ZipFile": code}, Timeout=10,
                Tags={"sim2real": CHECK},
            )["FunctionArn"]
            break
        except ClientError as exc:
            # A new role is not assumable by Lambda until IAM has propagated it.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 1, "MaxAttempts": 120})
    return arn


def _send(ctx, method: str, url: str, body: bytes | None, content_type: str | None):
    """A SigV4-signed request for execute-api; returns (status, body text)."""
    env = ctx.subprocess_env()
    creds = Credentials(env["AWS_ACCESS_KEY_ID"], env["AWS_SECRET_ACCESS_KEY"],
                        env.get("AWS_SESSION_TOKEN"))
    headers = {"Content-Type": content_type} if content_type else {}
    req = AWSRequest(method=method, url=url, data=body, headers=headers)
    SigV4Auth(creds, "execute-api", ctx.region).add_auth(req)
    resp = requests.request(method, url, data=body, headers=dict(req.headers.items()),
                            timeout=30, verify=ctx.http_verify)
    return resp.status_code, resp.text


def _until_served(ctx, method, url, body, content_type):
    """Repeat a request until it is served 200: the route and the invoke grant go live
    asynchronously after the stage is created."""
    seen = []
    for attempt in range(20):
        status, text = _send(ctx, method, url, body, content_type)
        if status == 200:
            return json.loads(text)
        seen.append((status, text[:120]))
        time.sleep(min(1.5 * (attempt + 1), 6))
    raise AssertionError(f"{method} {url} never answered 200; last answers {seen[-3:]!r}")


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """Under payload format 2.0 a JSON or text body reaches the function as event.body, the exact
    UTF-8 text sent with isBase64Encoded false; a form body arrives base64-encoded; a GET has none.
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    agw = ctx.client("apigatewayv2")
    name = ctx.unique_name("sim2real-xsvc-rawbody-")
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]

    fn_arn = _function(ctx, lam, iam, name)

    api = agw.create_api(Name=name, ProtocolType="HTTP", Tags={"sim2real": CHECK})
    api_id = api["ApiId"]
    ctx.on_cleanup(_teardown(lambda: agw.delete_api(ApiId=api_id), "NotFoundException"))

    lam.add_permission(
        FunctionName=name, StatementId="gateway-invoke", Action="lambda:InvokeFunction",
        Principal="apigateway.amazonaws.com",
        SourceArn=f"arn:{partition}:execute-api:{ctx.region}:{ctx.account}:{api_id}/*/*",
    )
    ctx.on_cleanup(_teardown(
        lambda: lam.remove_permission(FunctionName=name, StatementId="gateway-invoke"),
        "ResourceNotFoundException"))

    integ = agw.create_integration(ApiId=api_id, IntegrationType="AWS_PROXY",
                                   IntegrationUri=fn_arn, PayloadFormatVersion="2.0")
    for key in ("POST /echo", "GET /echo"):
        agw.create_route(ApiId=api_id, RouteKey=key, AuthorizationType="AWS_IAM",
                         Target=f"integrations/{integ['IntegrationId']}")
    agw.create_stage(ApiId=api_id, StageName="$default", AutoDeploy=True)
    url = ctx.stage_url(api["ApiEndpoint"], "$default") + "/echo"

    # A form-encoded body is still a str in the event, but carries the client's bytes base64-encoded.
    cases = (("application/json", _JSON_TEXT, False),
             ("text/plain; charset=utf-8", _PLAIN_TEXT, False),
             ("application/x-www-form-urlencoded", _FORM_TEXT, True))
    for content_type, text, encoded in cases:
        sent = text.encode("utf-8")
        want = base64.b64encode(sent).decode("ascii") if encoded else text
        got = _until_served(ctx, "POST", url, sent, content_type)
        assert got["has_body"] is True, f"{content_type}: the event carried no body key: {got!r}"
        assert got["body_type"] == "str", (
            f"{content_type}: event.body should be a str, the function saw {got['body_type']!r}")
        assert got["is_base64"] is encoded, (
            f"{content_type}: isBase64Encoded should be {encoded!r}, was {got['is_base64']!r}")
        assert got["body"] == want, (
            f"{content_type}: event.body should be {want!r} for the text sent {text!r}, "
            f"got {got['body']!r}")
        assert got["digest"] == hashlib.sha256(want.encode("utf-8")).hexdigest(), (
            f"{content_type}: the function's digest of event.body differs from the expected "
            f"string's: {got['digest']!r}")

    bare = _until_served(ctx, "GET", url, None, None)
    assert bare["has_body"] is False, f"a GET with no body still delivered one: {bare!r}"
    assert bare["body_type"] == "NoneType", f"a bodiless GET exposed body {bare['body']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
