"""uncached-request-authorizer-runs-the-function-on-every-request."""
from __future__ import annotations

import io
import json
import time
import zipfile

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "uncached-request-authorizer-runs-the-function-on-every-request"
GROUP = "authorizers"
SERVICES = ["apigateway", "lambda"]

_TAG = {"sim2real": CHECK}
_HEADER = "X-Caller"

# The authorizer allows the whole API and hands back the request id it was invoked for, so each
# answer names the request whose authorizer run produced the policy it was served under.
_SOURCE = """
def handler(event, context):
    api = event["methodArn"].split("/")[0]
    return {
        "principalId": "caller",
        "policyDocument": {
            "Version": "2012-10-17",
            "Statement": [{"Action": "execute-api:Invoke", "Effect": "Allow",
                           "Resource": api + "/*"}],
        },
        "context": {"decidedFor": event["requestContext"]["requestId"]},
    }
"""

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _zip(source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", source)
    return buf.getvalue()


def _create_function(lam, name: str, role_arn: str) -> str:
    """Create the authorizer function, retrying only while the new role is not yet assumable."""
    for attempt in range(10):
        try:
            arn = lam.create_function(
                FunctionName=name, Runtime="python3.13", Handler="index.handler",
                Role=role_arn, Code={"ZipFile": _zip(_SOURCE)}, Timeout=10, Tags=_TAG,
            )["FunctionArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )
    return arn


def _guarded_get(api, rest_id: str, parent: str, part: str, authorizer_id: str) -> None:
    """A GET resource behind ``authorizer_id`` whose MOCK reply reports the authorizer context."""
    rid = api.create_resource(restApiId=rest_id, parentId=parent, pathPart=part)["id"]
    api.put_method(restApiId=rest_id, resourceId=rid, httpMethod="GET",
                   authorizationType="CUSTOM", authorizerId=authorizer_id)
    api.put_integration(restApiId=rest_id, resourceId=rid, httpMethod="GET", type="MOCK",
                        requestTemplates={"application/json": '{"statusCode": 200}'})
    api.put_method_response(restApiId=rest_id, resourceId=rid, httpMethod="GET",
                            statusCode="200")
    api.put_integration_response(
        restApiId=rest_id, resourceId=rid, httpMethod="GET", statusCode="200",
        responseTemplates={"application/json": (
            '{"decidedFor": "$context.authorizer.decidedFor", "requestId": "$context.requestId"}'
        )},
    )


def _call(ctx, url: str) -> tuple[int, dict]:
    resp = requests.get(url, headers={_HEADER: "same-caller"}, timeout=30,
                        verify=ctx.http_verify)
    return resp.status_code, (resp.json() if resp.status_code == 200 else {"raw": resp.text})


def _first_ok(ctx, url: str) -> dict:
    """The first 200 from a freshly deployed stage; the stage and grant become live shortly after."""
    last = None
    for _ in range(10):
        last = _call(ctx, url)
        if last[0] == 200:
            return last[1]
        time.sleep(2)
    raise AssertionError(f"GET {url} never answered 200; last answer {last!r}")


@tags("axis:happy-path", "cap:c3", "cap:c7", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A REQUEST authorizer with caching off (TTL 0) runs its function for every request carrying
    the same identity, while a cached twin on the same API serves the second request from the
    first request's decision.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/configure-api-gateway-lambda-authorization.html
    Reference: https://docs.aws.amazon.com/apigateway/latest/api/API_CreateAuthorizer.html
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    api = ctx.client("apigateway")

    role = ctx.unique_name("sim2real-xsvc-uncr-")
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    fn = ctx.unique_name("sim2real-xsvc-uncf-")
    fn_arn = _create_function(lam, fn, role_arn)
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))

    rest_id = api.create_rest_api(
        name=ctx.unique_name("sim2real-xsvc-unca-"), endpointConfiguration={"types": ["REGIONAL"]},
        tags=_TAG,
    )["id"]
    ctx.on_cleanup(_teardown(lambda: api.delete_rest_api(restApiId=rest_id), "NotFoundException"))

    lam.add_permission(
        FunctionName=fn, StatementId="apigw-authorizers", Action="lambda:InvokeFunction",
        Principal="apigateway.amazonaws.com",
        SourceArn=f"arn:aws:execute-api:{ctx.region}:{ctx.account}:{rest_id}/authorizers/*",
    )
    uri = (f"arn:aws:apigateway:{ctx.region}:lambda:path/2015-03-31/functions/"
           f"{fn_arn}/invocations")
    identity = f"method.request.header.{_HEADER}"
    uncached = api.create_authorizer(
        restApiId=rest_id, name="uncached", type="REQUEST", authorizerUri=uri,
        identitySource=identity, authorizerResultTtlInSeconds=0,
    )
    cached = api.create_authorizer(
        restApiId=rest_id, name="cached", type="REQUEST", authorizerUri=uri,
        identitySource=identity, authorizerResultTtlInSeconds=300,
    )
    assert (uncached["authorizerResultTtlInSeconds"], cached["authorizerResultTtlInSeconds"]) == (
        0, 300
    ), f"authorizer TTLs were stored as {(uncached.get('authorizerResultTtlInSeconds'), cached.get('authorizerResultTtlInSeconds'))!r}"

    root = next(r["id"] for r in api.get_resources(restApiId=rest_id)["items"] if r["path"] == "/")
    _guarded_get(api, rest_id, root, "fresh", uncached["id"])
    _guarded_get(api, rest_id, root, "reused", cached["id"])
    api.create_deployment(restApiId=rest_id, stageName="probe")
    base = ctx.api_url(rest_id, "probe")

    # Caching off: every request's reply names that same request as the one its policy was made for.
    first = _first_ok(ctx, f"{base}/fresh")
    second = _first_ok(ctx, f"{base}/fresh")
    assert first["requestId"] != second["requestId"], (
        f"two stage requests shared one request id: {first!r} / {second!r}"
    )
    for reply in (first, second):
        assert isinstance(reply["requestId"], str) and reply["requestId"], (
            f"a stage reply named no request id: {reply!r}"
        )
        assert reply["decidedFor"] == reply["requestId"], (
            f"with caching off the authorizer must run for each request; reply {reply!r}"
        )

    # Cached twin: the second request with the same identity reuses the first request's decision.
    origin = _first_ok(ctx, f"{base}/reused")
    assert origin["decidedFor"] == origin["requestId"], (
        f"the first request behind the cached authorizer must run it; reply {origin!r}"
    )
    status, reused = _call(ctx, f"{base}/reused")
    assert status == 200, f"the cached authorizer's repeat request answered {status}: {reused!r}"
    assert reused["requestId"] != origin["requestId"], (
        f"the repeat request reused a request id: {reused!r}"
    )
    assert reused["decidedFor"] == origin["requestId"], (
        f"a cached decision must come from the first request, got {reused!r} after {origin!r}"
    )

    # The uncached authorizer still runs afresh after the cached one has an entry.
    status, third = _call(ctx, f"{base}/fresh")
    assert status == 200, f"the uncached authorizer's third request answered {status}: {third!r}"
    third_id = third["requestId"]
    assert isinstance(third_id, str) and third_id, f"the third reply named no request id: {third!r}"
    assert third["decidedFor"] == third_id, (
        f"with caching off the third request must be decided by its own run; reply {third!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
