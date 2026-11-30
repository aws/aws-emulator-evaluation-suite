"""apigw-get-and-put-methods-reach-lambda-through-one-post-integration-method."""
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

CHECK = "apigw-get-and-put-methods-reach-lambda-through-one-post-integration-method"
GROUP = "integration-method"
SERVICES = ["apigateway", "lambda"]

STAGE = "ledger"

_SOURCE = """
import base64
import json


def handler(event, context):
    raw = event.get("body")
    if raw is not None and event.get("isBase64Encoded"):
        raw = base64.b64decode(raw).decode()
    seen = {"verb": event.get("httpMethod"), "resource": event.get("resource"), "payload": raw,
            "fn": context.function_name}
    return {"statusCode": 200, "body": json.dumps(seen)}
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
    role = ctx.unique_name("sim2real-xsvc-ledg-")
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(_TRUST),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    name = ctx.unique_name("sim2real-xsvc-ledg-")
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
    "axis:happy-path",
    "concern:data-plane",
    "dp:endpoint",
    "plane:data",
    "cap:c3",
)
def run(ctx) -> None:
    """GET and PUT methods on one resource both invoke the function through integrations whose own
    method is POST, and the function still sees each client's method and the PUT body unchanged."""
    apigw, lam, iam = ctx.client("apigateway"), ctx.client("lambda"), ctx.client("iam")
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]
    fn_arn = _make_function(ctx, iam, lam)
    fn_name = lam.get_function(FunctionName=fn_arn)["Configuration"]["FunctionName"]

    api_id = apigw.create_rest_api(
        name=ctx.unique_name("sim2real-xsvc-ledg-"), endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK},
    )["id"]
    ctx.on_cleanup(lambda: _remove_api(apigw, api_id))
    root = apigw.get_resources(restApiId=api_id)["items"][0]["id"]
    res = apigw.create_resource(restApiId=api_id, parentId=root, pathPart="ledger")["id"]
    uri = (f"arn:{partition}:apigateway:{ctx.region}:lambda:path/2015-03-31/functions/"
           f"{fn_arn}/invocations")
    for verb in ("GET", "PUT"):
        apigw.put_method(restApiId=api_id, resourceId=res, httpMethod=verb,
                         authorizationType="AWS_IAM")
        apigw.put_integration(restApiId=api_id, resourceId=res, httpMethod=verb,
                              type="AWS_PROXY", integrationHttpMethod="POST", uri=uri)
    sid = "apigw-any-verb-ledger"
    lam.add_permission(
        FunctionName=fn_arn, StatementId=sid, Action="lambda:InvokeFunction",
        Principal="apigateway.amazonaws.com",
        SourceArn=f"arn:{partition}:execute-api:{ctx.region}:{ctx.account}:{api_id}/*/*/ledger",
    )
    ctx.on_cleanup(_teardown(lambda: lam.remove_permission(FunctionName=fn_arn, StatementId=sid),
                             "ResourceNotFoundException"))
    apigw.create_deployment(restApiId=api_id, stageName=STAGE)

    for verb in ("GET", "PUT"):
        stored = apigw.get_integration(restApiId=api_id, resourceId=res, httpMethod=verb)
        assert (stored["type"], stored["httpMethod"]) == ("AWS_PROXY", "POST"), (
            f"{verb} integration reads back as {stored['type']!r} {stored['httpMethod']!r}"
        )

    url = f"{ctx.api_url(api_id, STAGE)}/ledger"
    got = json.loads(_poll(ctx, "GET", url, 200))
    assert got == {"verb": "GET", "resource": "/ledger", "payload": None, "fn": fn_name}, (
        f"GET reached the function as {got!r}"
    )
    entry = "credit 42 to account seven"
    put = json.loads(_poll(ctx, "PUT", url, 200, entry))
    assert put == {"verb": "PUT", "resource": "/ledger", "payload": entry, "fn": fn_name}, (
        f"PUT reached the function as {put!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
