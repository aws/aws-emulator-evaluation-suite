"""apigw-lambda-proxy-integration-declared-with-get-rejected."""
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

CHECK = "apigw-lambda-proxy-integration-declared-with-get-rejected"
GROUP = "integration-method"
SERVICES = ["apigateway", "lambda"]

STAGE = "verbs"

_SOURCE = """
import json


def handler(event, context):
    body = {"served_by": context.invoked_function_arn, "resource": event.get("resource")}
    return {"statusCode": 200, "body": json.dumps(body)}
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
    role = ctx.unique_name("sim2real-xsvc-verb-")
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(_TRUST),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    name = ctx.unique_name("sim2real-xsvc-verb-")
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


def _poll_status(ctx, url: str, want: int):
    """Poll a stage path until it answers ``want``: a deployment and a grant go live async."""
    last = None
    deadline = time.monotonic() + _wait_s(ctx)
    while time.monotonic() < deadline:
        status, body = _signed_get(ctx, url)
        if status == want:
            return body
        last = (status, body[:200])
        time.sleep(3)
    raise AssertionError(f"{url!r} never answered {want}; last {last!r}")


@tags(
    "axis:rejection",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:endpoint",
    "plane:data",
    "cap:c3",
)
def run(ctx) -> None:
    """A Lambda proxy integration must call the function with POST: one declared with GET is
    stored as given, yet its stage answers 500 while a POST twin in the same deployment serves,
    and it serves once its integration method is set to POST and redeployed."""
    apigw, lam, iam = ctx.client("apigateway"), ctx.client("lambda"), ctx.client("iam")
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]
    fn_arn = _make_function(ctx, iam, lam)

    api_id = apigw.create_rest_api(
        name=ctx.unique_name("sim2real-xsvc-verb-"), endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK},
    )["id"]
    ctx.on_cleanup(lambda: _remove_api(apigw, api_id))
    root = apigw.get_resources(restApiId=api_id)["items"][0]["id"]
    uri = (f"arn:{partition}:apigateway:{ctx.region}:lambda:path/2015-03-31/functions/"
           f"{fn_arn}/invocations")
    resources = {}
    for path, verb in (("twin", "POST"), ("broken", "GET")):
        rid = apigw.create_resource(restApiId=api_id, parentId=root, pathPart=path)["id"]
        resources[path] = rid
        apigw.put_method(restApiId=api_id, resourceId=rid, httpMethod="GET",
                         authorizationType="AWS_IAM")
        stored = apigw.put_integration(restApiId=api_id, resourceId=rid, httpMethod="GET",
                                       type="AWS_PROXY", integrationHttpMethod=verb, uri=uri)
        assert stored["httpMethod"] == verb, (
            f"/{path} integration stored method {stored['httpMethod']!r}, sent {verb!r}"
        )
    sid = "apigw-get-any-path"
    lam.add_permission(
        FunctionName=fn_arn, StatementId=sid, Action="lambda:InvokeFunction",
        Principal="apigateway.amazonaws.com",
        SourceArn=f"arn:{partition}:execute-api:{ctx.region}:{ctx.account}:{api_id}/*/GET/*",
    )
    ctx.on_cleanup(_teardown(lambda: lam.remove_permission(FunctionName=fn_arn, StatementId=sid),
                             "ResourceNotFoundException"))
    apigw.create_deployment(restApiId=api_id, stageName=STAGE)
    base = ctx.api_url(api_id, STAGE)

    # The POST twin shares the deployment and the grant, so its 200 means both are live.
    twin = json.loads(_poll_status(ctx, f"{base}/twin", 200))
    assert twin == {"served_by": fn_arn, "resource": "/twin"}, f"twin served {twin!r}"
    for _ in range(3):
        status, body = _signed_get(ctx, f"{base}/broken")
        assert status == 500, (
            f"GET-declared Lambda integration answered {status} with {body[:200]!r}, expected 500"
        )
        assert json.loads(body) == {"message": "Internal server error"}, (
            f"GET-declared Lambda integration answered 500 with body {body[:200]!r}"
        )

    reread = apigw.get_integration(restApiId=api_id, resourceId=resources["broken"],
                                   httpMethod="GET")
    assert reread["httpMethod"] == "GET", f"stored integration method is {reread['httpMethod']!r}"
    apigw.update_integration(
        restApiId=api_id, resourceId=resources["broken"], httpMethod="GET",
        patchOperations=[{"op": "replace", "path": "/httpMethod", "value": "POST"}],
    )
    apigw.create_deployment(restApiId=api_id, stageName=STAGE)
    fixed = json.loads(_poll_status(ctx, f"{base}/broken", 200))
    assert fixed == {"served_by": fn_arn, "resource": "/broken"}, (
        f"after switching to POST the path served {fixed!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
