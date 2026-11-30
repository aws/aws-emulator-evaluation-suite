"""recreated-function-regains-no-versions-or-gateway-grant-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "recreated-function-regains-no-versions-or-gateway-grant-rejected"
GROUP = "function-deletion"
SERVICES = ["apigateway", "lambda"]

_TRUST_LAMBDA = json.dumps({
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

_GENERATION = """
import json


def handler(event, context):
    return {"statusCode": 200, "headers": {"Content-Type": "application/json"},
            "body": json.dumps({"generation": %d})}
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


def _refusal(fn):
    """(Error.Code, Error.Message) of the refusal ``fn()`` raises; a success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _package(generation: int) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("gen.py", _GENERATION % generation)
    return buf.getvalue()


def _exec_role(ctx, iam) -> str:
    name = ctx.unique_name("sim2real-regen-role-")
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=_TRUST_LAMBDA,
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


def _make_function(ctx, lam, name: str, role_arn: str, generation: int) -> str:
    # Until IAM propagates the new role, Lambda refuses it as not assumable.
    for attempt in range(10):
        try:
            arn = lam.create_function(
                FunctionName=name, Runtime="python3.13", Role=role_arn, Handler="gen.handler",
                Code={"ZipFile": _package(generation)}, Timeout=15, MemorySize=128,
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


def _grant(ctx, lam, name: str, api_id: str) -> None:
    lam.add_permission(
        FunctionName=name, StatementId="apigateway-get-generation",
        Action="lambda:InvokeFunction", Principal="apigateway.amazonaws.com",
        SourceArn=f"arn:aws:execute-api:{ctx.region}:{ctx.account}:{api_id}/*/GET/generation",
    )


def _remove_api(ag, api_id: str) -> None:
    # DeleteRestApi is throttled account-wide; back off within a fixed attempt count.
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


def _versions(lam, name: str) -> list[str]:
    found = []
    for page in lam.get_paginator("list_versions_by_function").paginate(FunctionName=name):
        found.extend(v["Version"] for v in page["Versions"])
    return sorted(found)


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """Deleting a function removes its published versions and its resource policy for good: a
    function re-created under the same name has neither, and a gateway method reaches the new code
    only after the invoke grant is added again.
    """
    ag = ctx.client("apigateway")
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")

    role_arn = _exec_role(ctx, iam)
    fn = ctx.unique_name("sim2real-regen-fn-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    fn_arn = _make_function(ctx, lam, fn, role_arn, 1)
    published = lam.publish_version(FunctionName=fn)["Version"]
    assert published == "1", f"the first published version was {published!r}, expected '1'"

    api = ag.create_rest_api(
        name=ctx.unique_name("sim2real-regen-api-"),
        endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK},
    )
    api_id = api["id"]
    ctx.on_cleanup(lambda: _remove_api(ag, api_id))
    res_id = ag.create_resource(
        restApiId=api_id, parentId=api["rootResourceId"], pathPart="generation")["id"]
    ag.put_method(restApiId=api_id, resourceId=res_id, httpMethod="GET",
                  authorizationType="AWS_IAM")
    ag.put_integration(
        restApiId=api_id, resourceId=res_id, httpMethod="GET", type="AWS_PROXY",
        integrationHttpMethod="POST",
        uri=f"arn:aws:apigateway:{ctx.region}:lambda:path/2015-03-31/functions/{fn_arn}/invocations",
    )
    _grant(ctx, lam, fn, api_id)

    before = ag.test_invoke_method(restApiId=api_id, resourceId=res_id, httpMethod="GET")
    assert before["status"] == 200, f"the first generation answered {before['status']!r}"
    assert json.loads(before["body"]) == {"generation": 1}, (
        f"the first generation's body arrived as {before['body']!r}")

    lam.delete_function(FunctionName=fn)
    gone = _refusal(lambda: lam.get_function(FunctionName=fn))
    assert gone == ("ResourceNotFoundException", f"Function not found: {fn_arn}"), (
        f"reading the deleted function gave {gone!r}")
    gone_version = _refusal(lambda: lam.get_function(FunctionName=fn, Qualifier="1"))
    assert gone_version == ("ResourceNotFoundException", f"Function not found: {fn_arn}:1"), (
        f"reading the deleted function's version 1 gave {gone_version!r}")

    again_arn = _make_function(ctx, lam, fn, role_arn, 2)
    assert again_arn == fn_arn, (
        f"the re-created function's ARN differs from the deleted one's ({len(again_arn)} chars)")
    listed = _versions(lam, fn)
    assert listed == ["$LATEST"], (
        f"the re-created function lists versions {listed!r}; only $LATEST was expected")
    old_version = _refusal(lambda: lam.get_function(FunctionName=fn, Qualifier="1"))
    assert old_version == ("ResourceNotFoundException", f"Function not found: {fn_arn}:1"), (
        f"reading version 1 on the re-created function gave {old_version!r}")
    no_policy = _refusal(lambda: lam.get_policy(FunctionName=fn))
    assert no_policy == ("ResourceNotFoundException", "The resource you requested does not exist."), (
        f"reading the re-created function's resource policy gave {no_policy!r}")

    _grant(ctx, lam, fn, api_id)
    after = ag.test_invoke_method(restApiId=api_id, resourceId=res_id, httpMethod="GET")
    assert after["status"] == 200, f"the re-created function answered {after['status']!r}"
    assert json.loads(after["body"]) == {"generation": 2}, (
        f"the integration, unchanged, must reach the re-created code; body was {after['body']!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
