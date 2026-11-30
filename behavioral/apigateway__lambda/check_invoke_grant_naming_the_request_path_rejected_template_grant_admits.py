"""invoke-grant-naming-the-request-path-rejected-template-grant-admits."""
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

CHECK = "invoke-grant-naming-the-request-path-rejected-template-grant-admits"
GROUP = "invoke-permission"
SERVICES = ["apigateway", "lambda"]

_STAGE = "edge"

_HANDLER = """
import json


def handler(event, context):
    return {
        "statusCode": 200,
        "headers": {"Content-Type": "application/json"},
        "body": json.dumps({
            "resource": event.get("resource"),
            "path": event.get("path"),
            "id": (event.get("pathParameters") or {}).get("id"),
        }),
    }
"""

_LAMBDA_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}


def _teardown(undo, *not_found: str):
    """A cleanup that tolerates only the resource's own not-found codes and raises on the rest."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str) -> None:
    """Delete the function's log group until three reads in a row find it absent."""
    deadline = time.monotonic() + 120
    absent = 0
    while absent < 3:
        groups = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in groups):
            absent = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            absent += 1
        if absent < 3:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group {name} kept reappearing after deletes")
            time.sleep(4)


def _zip(source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("app.py", source)
    return buf.getvalue()


def _make_function(ctx, lam, name: str, role_arn: str) -> str:
    """Create the function, retrying while the new role is not yet assumable by Lambda."""
    for attempt in range(10):
        try:
            arn = lam.create_function(
                FunctionName=name, Runtime="python3.12", Role=role_arn, Handler="app.handler",
                Code={"ZipFile": _zip(_HANDLER)}, Timeout=10, MemorySize=128,
                Tags={"sim2real": CHECK},
            )["FunctionArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(FunctionName=name,
                                              WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return arn


def _get(ctx, url: str):
    """A GET signed for execute-api with the caller's own keys: (status, body text)."""
    env = ctx.subprocess_env()
    creds = Credentials(env["AWS_ACCESS_KEY_ID"], env["AWS_SECRET_ACCESS_KEY"],
                        env.get("AWS_SESSION_TOKEN"))
    req = AWSRequest(method="GET", url=url)
    SigV4Auth(creds, "execute-api", ctx.region).add_auth(req)
    resp = requests.get(url, headers=dict(req.headers.items()), timeout=30,
                        verify=ctx.http_verify)
    return resp.status_code, resp.text


def _await(ctx, url: str, want: int, waiting_on: tuple[int, ...]):
    """GET until the stage answers ``want``; only the codes in ``waiting_on`` mean not ready yet,
    and so does a host name a new API has not published to DNS yet."""
    status, body = None, ""
    for attempt in range(10):
        try:
            status, body = _get(ctx, url)
        except requests.exceptions.ConnectionError as exc:
            status, body = None, f"connection failed: {exc}"
        if status is not None and (status == want or status not in waiting_on):
            return status, body
        time.sleep(min(2 ** attempt, 30))
    return status, body


def _route(ag, api_id: str, parent: str, part: str, fn_arn: str, region: str) -> str:
    """A GET /<part>/{id} method proxied to the function, signed callers only."""
    top = ag.create_resource(restApiId=api_id, parentId=parent, pathPart=part)["id"]
    leaf = ag.create_resource(restApiId=api_id, parentId=top, pathPart="{id}")["id"]
    ag.put_method(restApiId=api_id, resourceId=leaf, httpMethod="GET",
                  authorizationType="AWS_IAM",
                  requestParameters={"method.request.path.id": True})
    ag.put_integration(
        restApiId=api_id, resourceId=leaf, httpMethod="GET", type="AWS_PROXY",
        integrationHttpMethod="POST",
        uri=f"arn:aws:apigateway:{region}:lambda:path/2015-03-31/functions/{fn_arn}/invocations",
    )
    return leaf


@tags("axis:rejection", "cap:c3", "cap:c7", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """API Gateway invokes a proxy function as {api}/{stage}/{verb}/{resource template}: a grant
    naming the template admits /items/7, one naming the request path /orders/42 refuses it with 500
    until the template grant for /orders/{id} is added."""
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    ag = ctx.client("apigateway")

    role = ctx.unique_name("sim2real-xsvc-fnrole-")[:64]
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(_LAMBDA_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    fn = ctx.unique_name("sim2real-xsvc-echo-")[:64]
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    fn_arn = _make_function(ctx, lam, fn, role_arn)

    api_id = ag.create_rest_api(
        name=ctx.unique_name("sim2real-xsvc-grant-"), description="sim2real invoke grant scope",
        endpointConfiguration={"types": ["REGIONAL"]}, tags={"sim2real": CHECK},
    )["id"]
    ctx.on_cleanup(_teardown(lambda: ag.delete_rest_api(restApiId=api_id), "NotFoundException"))
    root = next(r["id"] for r in ag.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    _route(ag, api_id, root, "items", fn_arn, ctx.region)
    _route(ag, api_id, root, "orders", fn_arn, ctx.region)

    api_arn = f"arn:aws:execute-api:{ctx.region}:{ctx.account}:{api_id}"
    lam.add_permission(FunctionName=fn, StatementId="items-template",
                       Action="lambda:InvokeFunction", Principal="apigateway.amazonaws.com",
                       SourceArn=f"{api_arn}/{_STAGE}/GET/items/{{id}}")
    lam.add_permission(FunctionName=fn, StatementId="orders-request-path",
                       Action="lambda:InvokeFunction", Principal="apigateway.amazonaws.com",
                       SourceArn=f"{api_arn}/{_STAGE}/GET/orders/42")

    ag.create_deployment(restApiId=api_id, stageName=_STAGE)
    base = ctx.api_url(api_id, _STAGE)

    status, body = _await(ctx, f"{base}/items/7", 200, (403, 404, 500))
    assert status == 200, f"GET /items/7 under the template grant answered {status}: {body[:200]!r}"
    echoed = json.loads(body)
    assert echoed == {"resource": "/items/{id}", "path": "/items/7", "id": "7"}, (
        f"the function saw {echoed!r}, expected resource /items/{{id}}, path /items/7, id 7"
    )

    refused = [_get(ctx, f"{base}/orders/42") for _ in range(3)]
    assert all(s == 500 for s, _ in refused), (
        f"GET /orders/42 under a grant naming the request path answered {[s for s, _ in refused]!r}"
    )
    assert json.loads(refused[0][1]) == {"message": "Internal server error"}, (
        f"the refused call's body was {refused[0][1][:200]!r}"
    )

    lam.add_permission(FunctionName=fn, StatementId="orders-template",
                       Action="lambda:InvokeFunction", Principal="apigateway.amazonaws.com",
                       SourceArn=f"{api_arn}/{_STAGE}/GET/orders/{{id}}")
    status, body = _await(ctx, f"{base}/orders/42", 200, (500,))
    assert status == 200, (
        f"GET /orders/42 after the template grant answered {status}: {body[:200]!r}"
    )
    assert json.loads(body) == {"resource": "/orders/{id}", "path": "/orders/42", "id": "42"}, (
        f"the restored call reached the function with {body[:200]!r}"
    )

    policy = json.loads(lam.get_policy(FunctionName=fn)["Policy"])
    sids = sorted(s["Sid"] for s in policy["Statement"])
    assert sids == ["items-template", "orders-request-path", "orders-template"], (
        f"the function policy holds statements {sids!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
