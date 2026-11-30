"""apigw-signed-stage-request-pushes-one-lambda-invocation-per-request."""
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

CHECK = "apigw-signed-stage-request-pushes-one-lambda-invocation-per-request"
GROUP = "invocation"
SERVICES = ["apigateway", "lambda"]

STAGE = "push"

_SOURCE = """
import json


def handler(event, context):
    ctx = event.get("requestContext") or {}
    ident = ctx.get("identity") or {}
    report = {
        "invocation": context.aws_request_id,
        "function": context.invoked_function_arn,
        "method": event.get("httpMethod"),
        "resource": event.get("resource"),
        "query": event.get("queryStringParameters"),
        "caller": ident.get("userArn"),
        "api": ctx.get("apiId"),
        "stage": ctx.get("stage"),
        "edge_request": ctx.get("requestId"),
    }
    return {"statusCode": 200, "headers": {"Content-Type": "application/json"},
            "body": json.dumps(report)}
"""

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}


def _teardown(undo, *not_found: str):
    """Run undo(); only the resource's own not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _remove_api(apigw, api_id: str) -> None:
    """DeleteRestApi is rate limited per account, so a refusal backs off and retries a few times."""
    for attempt in range(6):
        try:
            apigw.delete_rest_api(restApiId=api_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NotFoundException":
                return
            if code != "TooManyRequestsException" or attempt == 5:
                raise
            time.sleep(5 * 2**attempt)


def _wait_s(ctx) -> float:
    """How long to wait for a stage to go live: two minutes, within the time the check has left."""
    left = ctx.time_left()
    return 120.0 if left is None else max(5.0, min(120.0, left - 30.0))


def _zip(source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("app.py", source)
    return buf.getvalue()


def _make_function(ctx, iam, lam) -> str:
    """A function under a role with no permissions at all, so it writes no log group."""
    role = ctx.unique_name("sim2real-xsvc-push-")
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(_TRUST),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    name = ctx.unique_name("sim2real-xsvc-push-")
    for attempt in range(10):
        try:
            arn = lam.create_function(
                FunctionName=name, Runtime="python3.13", Role=role_arn, Handler="app.handler",
                Code={"ZipFile": _zip(_SOURCE)}, Timeout=10, Tags={"sim2real": CHECK},
            )["FunctionArn"]
            break
        except ClientError as exc:
            # A new role is not assumable by Lambda until IAM has propagated it.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 * 2**attempt, 20))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(FunctionName=name,
                                              WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return arn


def _signed_get(ctx, url: str):
    """A SigV4-signed GET to the stage; returns (status, body text) for any HTTP status."""
    env = ctx.subprocess_env()
    creds = Credentials(env["AWS_ACCESS_KEY_ID"], env["AWS_SECRET_ACCESS_KEY"],
                        env.get("AWS_SESSION_TOKEN"))
    req = AWSRequest(method="GET", url=url)
    SigV4Auth(creds, "execute-api", ctx.region).add_auth(req)
    resp = requests.get(url, headers=dict(req.headers.items()), timeout=30,
                        verify=ctx.http_verify, allow_redirects=False)
    return resp.status_code, resp.text


def _until_served(ctx, url: str) -> dict:
    """Poll a fresh stage until it answers 200: a new deployment and grant become live async."""
    last = None
    deadline = time.monotonic() + _wait_s(ctx)
    while time.monotonic() < deadline:
        status, body = _signed_get(ctx, url)
        if status == 200:
            return json.loads(body)
        last = (status, body[:200])
        time.sleep(3)
    raise AssertionError(f"stage never answered 200 for {url!r}; last {last!r}")


@tags(
    "axis:happy-path",
    "concern:data-plane",
    "dp:endpoint",
    "plane:data",
    "cap:c3",
)
def run(ctx) -> None:
    """Each signed request to an AWS_PROXY stage makes API Gateway invoke the function once,
    synchronously, and return that invocation's own output, tagged with the caller's identity."""
    apigw, lam, iam = ctx.client("apigateway"), ctx.client("lambda"), ctx.client("iam")
    caller = ctx.client("sts").get_caller_identity()["Arn"]
    partition = caller.split(":")[1]
    fn_arn = _make_function(ctx, iam, lam)

    api_id = apigw.create_rest_api(
        name=ctx.unique_name("sim2real-xsvc-push-"), endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK},
    )["id"]
    ctx.on_cleanup(lambda: _remove_api(apigw, api_id))
    root = apigw.get_resources(restApiId=api_id)["items"][0]["id"]
    res = apigw.create_resource(restApiId=api_id, parentId=root, pathPart="orders")["id"]
    apigw.put_method(restApiId=api_id, resourceId=res, httpMethod="GET",
                     authorizationType="AWS_IAM")
    apigw.put_integration(
        restApiId=api_id, resourceId=res, httpMethod="GET", type="AWS_PROXY",
        integrationHttpMethod="POST",
        uri=f"arn:{partition}:apigateway:{ctx.region}:lambda:path/2015-03-31/functions/"
            f"{fn_arn}/invocations",
    )
    sid = "apigw-get-orders"
    lam.add_permission(
        FunctionName=fn_arn, StatementId=sid, Action="lambda:InvokeFunction",
        Principal="apigateway.amazonaws.com",
        SourceArn=f"arn:{partition}:execute-api:{ctx.region}:{ctx.account}:{api_id}/*/GET/orders",
    )
    ctx.on_cleanup(_teardown(lambda: lam.remove_permission(FunctionName=fn_arn, StatementId=sid),
                             "ResourceNotFoundException"))
    apigw.create_deployment(restApiId=api_id, stageName=STAGE)

    base = f"{ctx.api_url(api_id, STAGE)}/orders"
    first = _until_served(ctx, f"{base}?pick=alpha")
    status, body = _signed_get(ctx, f"{base}?pick=beta")
    assert status == 200, f"second signed GET answered {status}, body {body[:200]!r}"
    second = json.loads(body)

    for label, seen, want in (("first", first, "alpha"), ("second", second, "beta")):
        assert seen["function"] == fn_arn, (
            f"{label} request ran a function other than the integrated one: {seen['function']!r}"
        )
        assert seen["method"] == "GET" and seen["resource"] == "/orders", (
            f"{label} request reached the function as {seen['method']!r} {seen['resource']!r}"
        )
        assert seen["query"] == {"pick": want}, (
            f"{label} request carried query {seen['query']!r}, expected {{'pick': {want!r}}}"
        )
        assert seen["caller"] == caller, (
            f"{label} request's identity.userArn does not name the signing principal: "
            f"{'absent' if seen['caller'] is None else 'a different principal'}"
        )
        assert seen["api"] == api_id and seen["stage"] == STAGE, (
            f"{label} request named api/stage {seen['api'] == api_id!r}/{seen['stage']!r}"
        )
    assert first["invocation"] != second["invocation"], (
        "two stage requests were answered by the same Lambda invocation id"
    )
    assert first["edge_request"] != second["edge_request"], (
        "two stage requests carried the same API Gateway request id"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
