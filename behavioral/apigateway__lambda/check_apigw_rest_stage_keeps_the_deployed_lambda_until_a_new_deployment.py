"""apigw-rest-stage-keeps-the-deployed-lambda-until-a-new-deployment."""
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

CHECK = "apigw-rest-stage-keeps-the-deployed-lambda-until-a-new-deployment"
GROUP = "deployment"
SERVICES = ["apigateway", "lambda"]

STAGE = "pinned"

_SOURCE = """
import json


def handler(event, context):
    return {"statusCode": 200, "body": json.dumps({"backend": context.function_name})}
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


def _make_role(ctx, iam) -> str:
    """An execution role with no permissions, so the functions write no log group."""
    role = ctx.unique_name("sim2real-xsvc-pin-")
    arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(_TRUST),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    return arn


def _make_function(ctx, lam, role_arn: str) -> tuple[str, str]:
    """(name, arn) of a new active function running _SOURCE."""
    name = ctx.unique_name("sim2real-xsvc-pin-")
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
    return name, arn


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
    """A REST stage has no automatic deployment: repointing an integration at another function
    leaves the stage invoking the deployed one until a new deployment carries the change."""
    apigw, lam, iam = ctx.client("apigateway"), ctx.client("lambda"), ctx.client("iam")
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]
    role_arn = _make_role(ctx, iam)
    first, first_arn = _make_function(ctx, lam, role_arn)
    second, second_arn = _make_function(ctx, lam, role_arn)

    api_id = apigw.create_rest_api(
        name=ctx.unique_name("sim2real-xsvc-pin-"), endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK},
    )["id"]
    ctx.on_cleanup(lambda: _remove_api(apigw, api_id))
    root = apigw.get_resources(restApiId=api_id)["items"][0]["id"]
    res = apigw.create_resource(restApiId=api_id, parentId=root, pathPart="quote")["id"]
    apigw.put_method(restApiId=api_id, resourceId=res, httpMethod="GET",
                     authorizationType="AWS_IAM")

    def uri(arn: str) -> str:
        return (f"arn:{partition}:apigateway:{ctx.region}:lambda:path/2015-03-31/functions/"
                f"{arn}/invocations")

    apigw.put_integration(restApiId=api_id, resourceId=res, httpMethod="GET", type="AWS_PROXY",
                          integrationHttpMethod="POST", uri=uri(first_arn))
    source = f"arn:{partition}:execute-api:{ctx.region}:{ctx.account}:{api_id}/*/GET/quote"
    for fn_arn in (first_arn, second_arn):
        lam.add_permission(FunctionName=fn_arn, StatementId="apigw-get-quote",
                           Action="lambda:InvokeFunction", Principal="apigateway.amazonaws.com",
                           SourceArn=source)
        ctx.on_cleanup(_teardown(
            lambda a=fn_arn: lam.remove_permission(FunctionName=a, StatementId="apigw-get-quote"),
            "ResourceNotFoundException"))
    deployed = apigw.create_deployment(restApiId=api_id, stageName=STAGE)["id"]
    url = f"{ctx.api_url(api_id, STAGE)}/quote"
    served = json.loads(_poll(ctx, "GET", url, 200))
    assert served == {"backend": first}, f"first deployment served {served!r}"

    apigw.update_integration(
        restApiId=api_id, resourceId=res, httpMethod="GET",
        patchOperations=[{"op": "replace", "path": "/uri", "value": uri(second_arn)}],
    )
    stored = apigw.get_integration(restApiId=api_id, resourceId=res, httpMethod="GET")
    assert stored["uri"] == uri(second_arn), "the integration does not read back the new function"
    for _ in range(3):
        status, text = _signed(ctx, "GET", url)
        assert (status, json.loads(text)) == (200, {"backend": first}), (
            f"undeployed integration change reached the stage: {status} {text[:200]!r}"
        )
    stage = apigw.get_stage(restApiId=api_id, stageName=STAGE)
    assert stage["deploymentId"] == deployed, "the stage moved off its deployment without one"

    redeployed = apigw.create_deployment(restApiId=api_id, stageName=STAGE)["id"]
    assert redeployed != deployed, "the new deployment reused the first deployment's id"
    # The new deployment reaches the stage asynchronously: poll until it serves the new function.
    deadline = time.monotonic() + _wait_s(ctx)
    while True:
        status, text = _signed(ctx, "GET", url)
        if status == 200 and json.loads(text) == {"backend": second}:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"redeployed stage still served {status} {text[:200]!r}")
        time.sleep(3)
    stage = apigw.get_stage(restApiId=api_id, stageName=STAGE)
    assert stage["deploymentId"] == redeployed, "the stage does not name the new deployment"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
