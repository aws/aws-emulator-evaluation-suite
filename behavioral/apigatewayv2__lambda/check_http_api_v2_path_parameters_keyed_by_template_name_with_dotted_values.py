"""http-api-v2-path-parameters-keyed-by-template-name-with-dotted-values."""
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

CHECK = "http-api-v2-path-parameters-keyed-by-template-name-with-dotted-values"
GROUP = "lambda-proxy-request-path"
SERVICES = ["apigatewayv2", "lambda"]

# The function echoes the route it was reached through and the path parameters it was given.
_HANDLER = """
import json


def handler(event, context):
    return {"statusCode": 200, "headers": {"content-type": "application/json"},
            "body": json.dumps({"route": event.get("routeKey"),
                                "has_params": "pathParameters" in event,
                                "params": event.get("pathParameters")})}
"""

# Each request path, the route it must select, and the exact pathParameters the event must hold.
_CASES = (
    ("/tenants/Acme-01/invoices/inv.2025.final~v2", "GET /tenants/{tenantId}/invoices/{invoiceId}",
     {"tenantId": "Acme-01", "invoiceId": "inv.2025.final~v2"}),
    ("/archive/report.v3.tar.gz", "GET /archive/{fileName}", {"fileName": "report.v3.tar.gz"}),
    ("/assets/img/2024/logo.final.png", "GET /assets/{proxy+}", {"proxy": "img/2024/logo.final.png"}),
)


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
    """A SigV4-signed GET for execute-api: (status, body text)."""
    env = ctx.subprocess_env()
    creds = Credentials(env["AWS_ACCESS_KEY_ID"], env["AWS_SECRET_ACCESS_KEY"],
                        env.get("AWS_SESSION_TOKEN"))
    req = AWSRequest(method="GET", url=url)
    SigV4Auth(creds, "execute-api", ctx.region).add_auth(req)
    resp = requests.get(url, headers=dict(req.headers.items()), timeout=30,
                        verify=ctx.http_verify)
    return resp.status_code, resp.text


def _served(ctx, url: str) -> dict:
    """GET until 200: routes and the invoke grant go live asynchronously after the stage exists."""
    seen = []
    for attempt in range(20):
        status, text = _get(ctx, url)
        if status == 200:
            return json.loads(text)
        seen.append((status, text[:120]))
        time.sleep(min(1.5 * (attempt + 1), 6))
    raise AssertionError(f"GET {url} never answered 200; last answers {seen[-3:]!r}")


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """Under payload format 2.0 event.pathParameters is keyed by each route template's names, with
    dotted values kept whole and a greedy {proxy+} holding every remaining segment; a route with
    no template variable delivers no pathParameters at all.
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    agw = ctx.client("apigatewayv2")
    name = ctx.unique_name("sim2real-xsvc-pathp-")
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
    for key in [case[1] for case in _CASES] + ["GET /status"]:
        agw.create_route(ApiId=api_id, RouteKey=key, AuthorizationType="AWS_IAM",
                         Target=f"integrations/{integ['IntegrationId']}")
    agw.create_stage(ApiId=api_id, StageName="$default", AutoDeploy=True)
    base = ctx.stage_url(api["ApiEndpoint"], "$default")

    for path, route, params in _CASES:
        got = _served(ctx, base + path)
        assert got["route"] == route, f"GET {path} should select {route!r}, selected {got['route']!r}"
        assert got["params"] == params, (
            f"GET {path}: pathParameters should be {params!r}, got {got['params']!r}")

    plain = _served(ctx, base + "/status")
    assert plain["route"] == "GET /status", f"GET /status selected {plain['route']!r}"
    assert plain["has_params"] is False, (
        f"a route with no template variable should carry no pathParameters, got {plain['params']!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
