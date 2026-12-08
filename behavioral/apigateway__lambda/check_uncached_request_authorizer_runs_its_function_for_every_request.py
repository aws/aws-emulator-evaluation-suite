"""uncached-request-authorizer-runs-its-function-for-every-request."""
from __future__ import annotations

import io
import json
import re
import secrets
import time
import zipfile

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "uncached-request-authorizer-runs-its-function-for-every-request"
GROUP = "request-authorizer-caching"
SERVICES = ["apigateway", "lambda"]

_ASSUME_BY_LAMBDA = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
})

# Allows only a caller presenting the per-run key, and stamps every verdict with a fresh token,
# so each response shows which authorizer run admitted it.
_AUTHORIZER = """
import os
import uuid


def handler(event, context):
    query = event.get("queryStringParameters") or {}
    effect = "Allow" if query.get("k") == os.environ["CALLER_KEY"] else "Deny"
    return {
        "principalId": "check-caller",
        "policyDocument": {"Version": "2012-10-17", "Statement": [
            {"Action": "execute-api:Invoke", "Effect": effect, "Resource": event["methodArn"]}]},
        "context": {"verdict": uuid.uuid4().hex},
    }
"""
_TOKEN = re.compile(r"[0-9a-f]{32}")
_STAGE = "probe"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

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


def _make_function(lam, name: str, role_arn: str, key: str) -> str:
    """Create the authorizer function, retrying only while the new role is not yet assumable."""
    for attempt in range(10):
        try:
            return lam.create_function(
                FunctionName=name, Runtime="python3.13", Handler="index.handler",
                Role=role_arn, Code={"ZipFile": _zip(_AUTHORIZER)}, Timeout=10,
                Environment={"Variables": {"CALLER_KEY": key}}, Tags={"sim2real": CHECK},
            )["FunctionArn"]
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidParameterValueException" or "assume" not in err["Message"]:
                raise
            time.sleep(min(2 ** attempt, 10))
    raise AssertionError("the new execution role never became assumable by Lambda")


def _guarded_route(ag, api_id: str, parent: str, path: str, authorizer_id: str) -> None:
    """GET /<path> behind ``authorizer_id``, answered by a mock that echoes the verdict token."""
    rid = ag.create_resource(restApiId=api_id, parentId=parent, pathPart=path)["id"]
    ag.put_method(restApiId=api_id, resourceId=rid, httpMethod="GET",
                  authorizationType="CUSTOM", authorizerId=authorizer_id)
    ag.put_integration(restApiId=api_id, resourceId=rid, httpMethod="GET", type="MOCK",
                       requestTemplates={"application/json": '{"statusCode": 200}'})
    ag.put_method_response(restApiId=api_id, resourceId=rid, httpMethod="GET", statusCode="200")
    ag.put_integration_response(
        restApiId=api_id, resourceId=rid, httpMethod="GET", statusCode="200",
        responseTemplates={"application/json": '{"verdict": "$context.authorizer.verdict"}'})


def _get(ctx, url: str, caller: str | None, key: str) -> tuple[int, str]:
    headers = {"X-Caller": caller} if caller is not None else {}
    resp = requests.get(url, params={"k": key}, headers=headers, timeout=30,
                        verify=ctx.http_verify)
    return resp.status_code, resp.text


def _first_200(ctx, url: str, caller: str, key: str, budget_s: float = 120.0) -> str:
    """The body of the first 200; a new stage and a new invoke grant take a moment to serve."""
    deadline = time.monotonic() + min(budget_s, ctx.time_left() - 60)
    while True:
        status, body = _get(ctx, url, caller, key)
        if status == 200:
            return body
        if time.monotonic() > deadline:
            raise AssertionError(f"GET {url} never answered 200; last {status} {body[:200]!r}")
        time.sleep(2)


def _verdict(body: str) -> str:
    token = json.loads(body).get("verdict", "")
    assert _TOKEN.fullmatch(token), f"the response carried no authorizer token: {body[:200]!r}"
    return token


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """With caching off, a REQUEST authorizer's function runs for each request, identical ones
    included, while a cached twin on the same function reuses one verdict for a repeated identity.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/configure-api-gateway-lambda-authorization.html
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    ag = ctx.client("apigateway")
    key = secrets.token_hex(16)

    role = ctx.unique_name("sim2real-xsvc-rqa-role-")
    iam.create_role(RoleName=role, AssumeRolePolicyDocument=_ASSUME_BY_LAMBDA,
                    Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    role_arn = iam.get_role(RoleName=role)["Role"]["Arn"]

    fn = ctx.unique_name("sim2real-xsvc-rqa-fn-")
    fn_arn = _make_function(lam, fn, role_arn, key)
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    partition = fn_arn.split(":")[1]

    api_id = ag.create_rest_api(name=ctx.unique_name("sim2real-xsvc-rqa-api-"),
                                endpointConfiguration={"types": ["REGIONAL"]},
                                tags={"sim2real": CHECK})["id"]
    ctx.on_cleanup(_teardown(lambda: ag.delete_rest_api(restApiId=api_id), "NotFoundException"))
    root = next(r["id"] for r in ag.get_resources(restApiId=api_id)["items"] if r["path"] == "/")

    uri = (f"arn:{partition}:apigateway:{ctx.region}:lambda:path/2015-03-31/functions/"
           f"{fn_arn}/invocations")
    for path, ttl in (("uncached", 0), ("cached", 300)):
        auth_id = ag.create_authorizer(
            restApiId=api_id, name=f"{path}-verdict", type="REQUEST", authorizerUri=uri,
            identitySource="method.request.header.X-Caller", authorizerResultTtlInSeconds=ttl,
        )["id"]
        _guarded_route(ag, api_id, root, path, auth_id)
    lam.add_permission(
        FunctionName=fn, StatementId="rest-api-authorizers", Action="lambda:InvokeFunction",
        Principal="apigateway.amazonaws.com",
        SourceArn=f"arn:{partition}:execute-api:{ctx.region}:{ctx.account}:{api_id}/authorizers/*",
    )
    ag.create_deployment(restApiId=api_id, stageName=_STAGE)
    base = ctx.rest_api_url(api_id, _STAGE)

    _first_200(ctx, f"{base}/uncached", "warm-up", key)
    _first_200(ctx, f"{base}/cached", "warm-up", key)

    uncached = []
    for _ in range(2):
        status, body = _get(ctx, f"{base}/uncached", "repeat-caller", key)
        assert status == 200, f"the uncached route refused the key holder: {status} {body[:200]!r}"
        uncached.append(_verdict(body))
    assert uncached[0] != uncached[1], (
        f"two identical requests through the uncached authorizer shared one verdict {uncached!r}"
    )

    cached = []
    for _ in range(2):
        status, body = _get(ctx, f"{base}/cached", "repeat-caller", key)
        assert status == 200, f"the cached route refused the key holder: {status} {body[:200]!r}"
        cached.append(_verdict(body))
    assert cached[0] == cached[1], (
        f"the cached authorizer ran again for a repeated identity: verdicts {cached!r}"
    )
    assert cached[0] not in uncached, (
        f"the cached route served a verdict {cached[0]!r} minted for the uncached route"
    )

    status, body = _get(ctx, f"{base}/uncached", "repeat-caller", "not-the-key")
    assert (status, json.loads(body)) == (403, {
        "Message": "User is not authorized to access this resource with an explicit deny"
                   " in an identity-based policy"}), (
        f"the uncached authorizer's deny for a wrong key answered {status} {body[:200]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
