"""http-api-iam-route-body-altered-after-signing-rejected-403."""
from __future__ import annotations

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

CHECK = "http-api-iam-route-body-altered-after-signing-rejected-403"
GROUP = "lambda-proxy-request-body"
SERVICES = ["apigatewayv2", "lambda"]

# The function hands back a marker and the body it was given, so a response holding the marker
# can only have come from an invocation.
_HANDLER = """
import json


def handler(event, context):
    return {"statusCode": 200, "headers": {"content-type": "application/json"},
            "body": json.dumps({"served_by": "function", "body": event.get("body")})}
"""

_SIGNED_FOR = '{"transfer": 100, "currency": "EUR"}'
_SUBSTITUTE = '{"transfer": 990, "currency": "EUR"}'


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


def _signed_headers(ctx, url: str, signed_body: bytes) -> dict:
    """SigV4 headers for an execute-api POST whose payload hash covers ``signed_body``."""
    env = ctx.subprocess_env()
    creds = Credentials(env["AWS_ACCESS_KEY_ID"], env["AWS_SECRET_ACCESS_KEY"],
                        env.get("AWS_SESSION_TOKEN"))
    req = AWSRequest(method="POST", url=url, data=signed_body,
                     headers={"Content-Type": "application/json"})
    SigV4Auth(creds, "execute-api", ctx.region).add_auth(req)
    return dict(req.headers.items())


def _post(ctx, url: str, signed_body: bytes, sent_body: bytes):
    """POST ``sent_body`` under a signature computed for ``signed_body``: (status, body text)."""
    resp = requests.post(url, data=sent_body, headers=_signed_headers(ctx, url, signed_body),
                         timeout=30, verify=ctx.http_verify)
    return resp.status_code, resp.text


def _settled(ctx, url: str, signed_body: bytes, sent_body: bytes, done):
    """Repeat a POST until ``done(status)``: the route and the invoke grant reach every gateway
    node asynchronously after the stage is created."""
    seen = []
    for attempt in range(20):
        status, text = _post(ctx, url, signed_body, sent_body)
        if done(status):
            return status, text
        seen.append((status, text[:120]))
        time.sleep(min(1.5 * (attempt + 1), 6))
    raise AssertionError(f"POST {url} never settled; last answers {seen[-3:]!r}")


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """An AWS_IAM route refuses with 403 a request whose body differs from the one its signature
    covers, and the function never answers it, while the same body signed for itself is served.
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    agw = ctx.client("apigatewayv2")
    name = ctx.unique_name("sim2real-xsvc-sigbody-")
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
    agw.create_route(ApiId=api_id, RouteKey="POST /transfers", AuthorizationType="AWS_IAM",
                     Target=f"integrations/{integ['IntegrationId']}")
    agw.create_stage(ApiId=api_id, StageName="$default", AutoDeploy=True)
    url = ctx.stage_url(api["ApiEndpoint"], "$default") + "/transfers"

    original = _SIGNED_FOR.encode()
    substitute = _SUBSTITUTE.encode()

    # Positive control.
    status, text = _settled(ctx, url, original, original, lambda st: st == 200)
    control = json.loads(text)
    assert control == {"served_by": "function", "body": _SIGNED_FOR}, (
        f"the correctly signed POST should reach the function with its body, got {control!r}")

    # Only a node's not-found for a route it does not serve yet is waited out here.
    status, text = _settled(ctx, url, original, substitute, lambda st: st != 404)
    assert status == 403, f"a body altered after signing should be refused 403, got {status}: {text!r}"
    refusal = json.loads(text)
    assert refusal == {"message": "Forbidden"}, (
        f"the refusal body should be the gateway's own Forbidden message, got {refusal!r}")
    assert "served_by" not in refusal, f"the function answered the altered request: {refusal!r}"

    status, text = _settled(ctx, url, substitute, substitute, lambda st: st == 200)
    restored = json.loads(text)
    assert restored == {"served_by": "function", "body": _SUBSTITUTE}, (
        f"the re-signed POST should reach the function with the substitute body, got {restored!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
