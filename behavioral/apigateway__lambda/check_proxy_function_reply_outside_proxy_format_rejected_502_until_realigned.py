"""proxy-function-reply-outside-proxy-format-rejected-502-until-realigned."""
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

CHECK = "proxy-function-reply-outside-proxy-format-rejected-502-until-realigned"
GROUP = "proxy-response-format"
SERVICES = ["apigateway", "lambda"]

_LAMBDA_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
})
_LOG_WRITE_POLICY = "log-write"


def _log_write_policy(ctx, role_arn: str) -> str:
    """The log writes a Lambda function makes, in the check's own account and Region."""
    partition = role_arn.split(":")[1]
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"],
            "Resource": f"arn:{partition}:logs:{ctx.region}:{ctx.account}:*",
        }],
    })

# Each revision succeeds as a function; only the first and last answer in the proxy format.
_ALIGNED = """
import json


def handler(event, context):
    return {"statusCode": 200, "headers": {"Content-Type": "application/json"},
            "body": json.dumps({"revision": "%s"})}
"""
_UNALIGNED = """
def handler(event, context):
    return "a bare string is not a proxy response object"
"""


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


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 5.0,
                    budget_s: float = 180.0) -> None:
    """Delete log group ``name`` until ``reads`` consecutive reads find it absent."""
    deadline = time.monotonic() + budget_s
    absent = 0
    while absent < reads:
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
        if absent < reads:
            if time.monotonic() > deadline:
                raise AssertionError(
                    f"log group still present after {budget_s}s of deletes; {absent} clean reads"
                )
            time.sleep(interval_s)


def _code(source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("reply.py", source)
    return buf.getvalue()


def _role(ctx, iam) -> str:
    name = ctx.unique_name("sim2real-pxfmt-role-")
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=_LAMBDA_TRUST,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]

    def remove() -> None:
        _teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName=_LOG_WRITE_POLICY),
                  "NoSuchEntity")()
        _teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity")()

    ctx.on_cleanup(remove)
    iam.put_role_policy(RoleName=name, PolicyName=_LOG_WRITE_POLICY,
                        PolicyDocument=_log_write_policy(ctx, arn))
    return arn


def _function(ctx, lam, name: str, role_arn: str) -> str:
    # Lambda refuses a role it cannot assume yet; a fresh role becomes assumable shortly.
    for attempt in range(10):
        try:
            arn = lam.create_function(
                FunctionName=name, Runtime="python3.13", Role=role_arn, Handler="reply.handler",
                Code={"ZipFile": _code(_ALIGNED % "first")}, Timeout=15, MemorySize=128,
                Tags={"sim2real": CHECK},
            )["FunctionArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return arn


def _replace_code(lam, name: str, source: str) -> None:
    lam.update_function_code(FunctionName=name, ZipFile=_code(source))
    lam.get_waiter("function_updated_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})


def _drop_api(ag, api_id: str) -> None:
    # The account-wide DeleteRestApi rate limit answers TooManyRequests; wait it out, bounded.
    for attempt in range(8):
        try:
            ag.delete_rest_api(restApiId=api_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NotFoundException":
                return
            if code != "TooManyRequestsException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt * 2, 30))


def _get(ctx, url: str):
    """A SigV4-signed GET; (status, body text)."""
    env = ctx.subprocess_env()
    creds = Credentials(env["AWS_ACCESS_KEY_ID"], env["AWS_SECRET_ACCESS_KEY"],
                        env.get("AWS_SESSION_TOKEN"))
    req = AWSRequest(method="GET", url=url)
    SigV4Auth(creds, "execute-api", ctx.region).add_auth(req)
    resp = requests.get(url, headers=dict(req.headers.items()), timeout=30,
                        verify=ctx.http_verify, allow_redirects=False)
    return resp.status_code, resp.text


def _await(ctx, url: str, want: int, what: str) -> str:
    """Repeat the GET until it answers ``want``: a new stage or new code takes a moment to serve."""
    deadline = time.monotonic() + 120
    while True:
        status, text = _get(ctx, url)
        if status == want:
            return text
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: expected {want} within 120s, last {status}: {text[:300]!r}")
        time.sleep(3)


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A proxy stage answers 502 with a fixed message while its function returns something other
    than a proxy response object, and serves again, with no redeploy, once the code is realigned.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/set-up-lambda-proxy-integrations.html
    """
    ag = ctx.client("apigateway")
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")

    role_arn = _role(ctx, iam)
    fn = ctx.unique_name("sim2real-pxfmt-fn-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    fn_arn = _function(ctx, lam, fn, role_arn)

    api = ag.create_rest_api(
        name=ctx.unique_name("sim2real-pxfmt-api-"),
        endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK},
    )
    api_id = api["id"]
    ctx.on_cleanup(lambda: _drop_api(ag, api_id))
    res_id = ag.create_resource(
        restApiId=api_id, parentId=api["rootResourceId"], pathPart="reply")["id"]
    ag.put_method(restApiId=api_id, resourceId=res_id, httpMethod="GET",
                  authorizationType="AWS_IAM")
    ag.put_integration(
        restApiId=api_id, resourceId=res_id, httpMethod="GET", type="AWS_PROXY",
        integrationHttpMethod="POST",
        uri=f"arn:aws:apigateway:{ctx.region}:lambda:path/2015-03-31/functions/{fn_arn}/invocations",
    )
    lam.add_permission(
        FunctionName=fn, StatementId="apigateway-get-reply", Action="lambda:InvokeFunction",
        Principal="apigateway.amazonaws.com",
        SourceArn=f"arn:aws:execute-api:{ctx.region}:{ctx.account}:{api_id}/*/GET/reply",
    )
    ag.create_deployment(restApiId=api_id, stageName="live")
    url = f"{ctx.rest_api_url(api_id, 'live')}/reply"

    first = json.loads(_await(ctx, url, 200, "aligned reply before the change"))
    assert first == {"revision": "first"}, f"the aligned function's body arrived as {first!r}"

    _replace_code(lam, fn, _UNALIGNED)
    rejected = _await(ctx, url, 502, "reply after the function stopped using the proxy format")
    assert json.loads(rejected) == {"message": "Internal server error"}, (
        f"a non-proxy-shaped function result must surface as the fixed 502 message; got "
        f"{rejected[:300]!r}")
    assert "bare string" not in rejected, (
        f"the function's unaligned return value leaked to the caller: {rejected[:300]!r}")

    invoked = lam.invoke(FunctionName=fn, Payload=b"{}")
    assert "FunctionError" not in invoked, (
        f"the unaligned revision must itself succeed as a function; it reported "
        f"{invoked.get('FunctionError')!r}")
    direct = json.loads(invoked["Payload"].read())
    assert direct == "a bare string is not a proxy response object", (
        f"invoked directly, the unaligned revision returned {direct!r}")

    _replace_code(lam, fn, _ALIGNED % "realigned")
    again = json.loads(_await(ctx, url, 200, "reply after the code was realigned"))
    assert again == {"revision": "realigned"}, (
        f"with no new deployment, the realigned function's body arrived as {again!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
