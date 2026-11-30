"""http-api-v2-function-chosen-status-codes-served-verbatim."""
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

CHECK = "http-api-v2-function-chosen-status-codes-served-verbatim"
GROUP = "lambda-proxy-response"
SERVICES = ["apigatewayv2", "lambda"]

# The function always succeeds; the status it answers with is the one named in the path, so every
# status the client sees must have been built from the function's return value.
_HANDLER = """
def handler(event, context):
    code = int(event["pathParameters"]["code"])
    return {
        "statusCode": code,
        "headers": {"content-type": "text/plain", "x-chosen-status": str(code)},
        "body": "function answered " + str(code),
        "isBase64Encoded": False,
    }
"""

_CODES = (201, 202, 404, 418, 503)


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


def _get(ctx, url: str):
    """A SigV4-signed GET for execute-api: (status, lower-cased headers, body text)."""
    env = ctx.subprocess_env()
    creds = Credentials(env["AWS_ACCESS_KEY_ID"], env["AWS_SECRET_ACCESS_KEY"],
                        env.get("AWS_SESSION_TOKEN"))
    req = AWSRequest(method="GET", url=url)
    SigV4Auth(creds, "execute-api", ctx.region).add_auth(req)
    resp = requests.get(url, headers=dict(req.headers.items()), timeout=30,
                        verify=ctx.http_verify)
    return resp.status_code, {k.lower(): v for k, v in resp.headers.items()}, resp.text


def _function_answer(ctx, url: str):
    """GET until the function's own header is present: the route and the invoke grant reach every
    gateway node asynchronously, and a node not yet serving them answers with its own error."""
    seen = []
    for attempt in range(20):
        status, headers, text = _get(ctx, url)
        if "x-chosen-status" in headers:
            return status, headers, text
        seen.append((status, text[:120]))
        time.sleep(min(1.5 * (attempt + 1), 6))
    raise AssertionError(f"GET {url} never carried the function's answer; last {seen[-3:]!r}")


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """Under payload format 2.0 the gateway answers with the statusCode, headers and body the
    function returned, a 4xx or 5xx included, and never substitutes its own error for them.
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    agw = ctx.client("apigatewayv2")
    name = ctx.unique_name("sim2real-xsvc-status-")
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
    agw.create_route(ApiId=api_id, RouteKey="GET /answer/{code}", AuthorizationType="AWS_IAM",
                     Target=f"integrations/{integ['IntegrationId']}")
    agw.create_stage(ApiId=api_id, StageName="$default", AutoDeploy=True)
    base = ctx.stage_url(api["ApiEndpoint"], "$default")

    for code in _CODES:
        status, headers, text = _function_answer(ctx, f"{base}/answer/{code}")
        assert status == code, f"the function returned statusCode {code}, the client saw {status}"
        assert headers.get("x-chosen-status") == str(code), (
            f"status {code}: the function's header should pass through, got "
            f"{headers.get('x-chosen-status')!r}")
        assert headers.get("content-type") == "text/plain", (
            f"status {code}: content-type should be the function's text/plain, got "
            f"{headers.get('content-type')!r}")
        assert text == f"function answered {code}", (
            f"status {code}: the body should be the function's own, got {text!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
