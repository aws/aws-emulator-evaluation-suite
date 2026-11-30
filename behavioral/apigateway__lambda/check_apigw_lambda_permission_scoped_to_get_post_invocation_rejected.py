"""apigw-lambda-permission-scoped-to-get-post-invocation-rejected."""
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

CHECK = "apigw-lambda-permission-scoped-to-get-post-invocation-rejected"
GROUP = "resource-policy"
SERVICES = ["apigateway", "lambda"]

STAGE = "scoped"

_SOURCE = """
import json


def handler(event, context):
    return {"statusCode": 200, "body": json.dumps({"answered": event.get("httpMethod")})}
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
    role = ctx.unique_name("sim2real-xsvc-scop-")
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(_TRUST),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    name = ctx.unique_name("sim2real-xsvc-scop-")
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


def _signed(ctx, method: str, url: str, body: str | None = None):
    """A SigV4-signed request to the stage; returns (status, body text) for any HTTP status."""
    env = ctx.subprocess_env()
    creds = Credentials(env["AWS_ACCESS_KEY_ID"], env["AWS_SECRET_ACCESS_KEY"],
                        env.get("AWS_SESSION_TOKEN"))
    headers = {"Content-Type": "text/plain"} if body is not None else {}
    req = AWSRequest(method=method, url=url, data=body or b"", headers=headers)
    SigV4Auth(creds, "execute-api", ctx.region).add_auth(req)
    resp = requests.request(method, url, data=body, headers=dict(req.headers.items()), timeout=30,
                            verify=ctx.http_verify, allow_redirects=False)
    return resp.status_code, resp.text


def _poll(ctx, method: str, url: str, want: int, body: str | None = None) -> str:
    """Re-send until the stage answers ``want``: a deployment and a grant become live async."""
    last = None
    deadline = time.monotonic() + _wait_s(ctx)
    while time.monotonic() < deadline:
        status, text = _signed(ctx, method, url, body)
        if status == want:
            return text
        last = (status, text[:200])
        time.sleep(3)
    raise AssertionError(f"{method} {url!r} never answered {want}; last {last!r}")


@tags(
    "axis:rejection",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:endpoint",
    "plane:data",
    "cap:c3",
)
def run(ctx) -> None:
    """The function's resource policy decides which API methods may push an invocation: a grant
    whose SourceArn names GET serves GET, refuses POST on the same path with 500, and a second
    grant for POST lets the identical POST through."""
    apigw, lam, iam = ctx.client("apigateway"), ctx.client("lambda"), ctx.client("iam")
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]
    fn_arn = _make_function(ctx, iam, lam)

    api_id = apigw.create_rest_api(
        name=ctx.unique_name("sim2real-xsvc-scop-"), endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK},
    )["id"]
    ctx.on_cleanup(lambda: _remove_api(apigw, api_id))
    root = apigw.get_resources(restApiId=api_id)["items"][0]["id"]
    res = apigw.create_resource(restApiId=api_id, parentId=root, pathPart="tickets")["id"]
    uri = (f"arn:{partition}:apigateway:{ctx.region}:lambda:path/2015-03-31/functions/"
           f"{fn_arn}/invocations")
    for verb in ("GET", "POST"):
        apigw.put_method(restApiId=api_id, resourceId=res, httpMethod=verb,
                         authorizationType="AWS_IAM")
        apigw.put_integration(restApiId=api_id, resourceId=res, httpMethod=verb,
                              type="AWS_PROXY", integrationHttpMethod="POST", uri=uri)
    source = f"arn:{partition}:execute-api:{ctx.region}:{ctx.account}:{api_id}/*"
    lam.add_permission(FunctionName=fn_arn, StatementId="get-only", Action="lambda:InvokeFunction",
                       Principal="apigateway.amazonaws.com", SourceArn=f"{source}/GET/tickets")
    ctx.on_cleanup(_teardown(
        lambda: lam.remove_permission(FunctionName=fn_arn, StatementId="get-only"),
        "ResourceNotFoundException"))
    apigw.create_deployment(restApiId=api_id, stageName=STAGE)
    url = f"{ctx.api_url(api_id, STAGE)}/tickets"

    # The granted GET answering is the barrier: the deployment and the policy are both live.
    granted = json.loads(_poll(ctx, "GET", url, 200))
    assert granted == {"answered": "GET"}, f"granted GET served {granted!r}"
    for _ in range(3):
        status, text = _signed(ctx, "POST", url, "open")
        assert status == 500, f"ungranted POST answered {status} with {text[:200]!r}, expected 500"
        assert json.loads(text) == {"message": "Internal server error"}, (
            f"ungranted POST answered 500 with body {text[:200]!r}"
        )
    policy = json.loads(lam.get_policy(FunctionName=fn_arn)["Policy"])
    sids = sorted(s["Sid"] for s in policy["Statement"])
    assert sids == ["get-only"], f"function policy statements are {sids!r}"

    lam.add_permission(FunctionName=fn_arn, StatementId="post-too", Action="lambda:InvokeFunction",
                       Principal="apigateway.amazonaws.com", SourceArn=f"{source}/POST/tickets")
    ctx.on_cleanup(_teardown(
        lambda: lam.remove_permission(FunctionName=fn_arn, StatementId="post-too"),
        "ResourceNotFoundException"))
    allowed = json.loads(_poll(ctx, "POST", url, 200, "open"))
    assert allowed == {"answered": "POST"}, f"POST after its grant served {allowed!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
