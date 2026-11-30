"""deploy-lambda-logging-config-empty-log-group-rejected."""
from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-lambda-logging-config-empty-log-group-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "lambda", "logs"]

_STACK_WAIT_S = 360.0
_LABEL = [{"Key": "sim2real", "Value": CHECK}]
_SOURCE = (
    "def handler(event, context):\n"
    "    print('trace ' + event['trace'])\n"
    "    return {'trace': event['trace']}\n"
)


def _body(fn_name: str, first_group: str, second_group: str, log_group) -> str:
    """Two owned log groups and a function whose LoggingConfig.LogGroup is ``log_group``."""
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "FirstLogs": {
                "Type": "AWS::Logs::LogGroup",
                "Properties": {"LogGroupName": first_group, "RetentionInDays": 1, "Tags": _LABEL},
            },
            "SecondLogs": {
                "Type": "AWS::Logs::LogGroup",
                "Properties": {"LogGroupName": second_group, "RetentionInDays": 1, "Tags": _LABEL},
            },
            "ExecRole": {
                "Type": "AWS::IAM::Role",
                "Properties": {
                    "AssumeRolePolicyDocument": {
                        "Version": "2012-10-17",
                        "Statement": [{
                            "Effect": "Allow",
                            "Principal": {"Service": "lambda.amazonaws.com"},
                            "Action": "sts:AssumeRole",
                        }],
                    },
                    "ManagedPolicyArns": [{"Fn::Sub": (
                        "arn:${AWS::Partition}:iam::aws:policy/service-role/"
                        "AWSLambdaBasicExecutionRole"
                    )}],
                    "Tags": _LABEL,
                },
            },
            "Writer": {
                "Type": "AWS::Lambda::Function",
                "Properties": {
                    "FunctionName": fn_name,
                    "Runtime": "python3.13",
                    "Handler": "index.handler",
                    "Role": {"Fn::GetAtt": ["ExecRole", "Arn"]},
                    "Code": {"ZipFile": _SOURCE},
                    "Timeout": 15,
                    "LoggingConfig": {"LogFormat": "Text", "LogGroup": log_group},
                    "Tags": _LABEL,
                },
            },
        },
    })


@tags(
    "axis:rejection",
    "cap:c3",
    "concern:deploy",
    "concern:negative-classes",
    "dp:api",
    "plane:control",
    "plane:data",
)
def run(ctx) -> None:
    """An empty LoggingConfig.LogGroup, below its 1-character minimum, fails the stack update and
    the function keeps logging to its group; a named group in the same update then receives logs.

    Reference:
    https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-properties-lambda-function-loggingconfig.html
    """
    cfn = ctx.client("cloudformation")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    fn_name = ctx.unique_name("sim2real-xsvc-lgcfg-")
    first = f"/sim2real/{ctx.unique_name('lgcfg-a-')}"
    second = f"/sim2real/{ctx.unique_name('lgcfg-b-')}"
    stack_name = ctx.unique_name("sim2real-xsvc-lgcfg-stk-")

    # registered first so they run after the stack delete: a late flush can recreate a group
    for group in (first, second, f"/aws/lambda/{fn_name}"):
        ctx.on_cleanup(lambda g=group: _purge_group(logs, g))
    stack_id = cfn.create_stack(
        StackName=stack_name, TemplateBody=_body(fn_name, first, second, {"Ref": "FirstLogs"}),
        Capabilities=["CAPABILITY_IAM"], Tags=_LABEL,
    )["StackId"]
    ctx.on_cleanup(lambda sid=stack_id: _remove_stack(ctx, cfn, sid))
    _must_end(cfn, _await(ctx, cfn, stack_id), "CREATE_COMPLETE")

    # positive control: an invocation's output lands in the configured group
    assert _log_group_of(lam, fn_name) == first, (
        f"LoggingConfig.LogGroup reads {_log_group_of(lam, fn_name)!r}, expected the first group"
    )
    _invoke_and_find(lam, logs, fn_name, first)

    # break one thing: LogGroup becomes the empty string
    cfn.update_stack(
        StackName=stack_id, TemplateBody=_body(fn_name, first, second, ""),
        Capabilities=["CAPABILITY_IAM"],
    )
    final = _await(ctx, cfn, stack_id)
    assert final["StackStatus"] == "UPDATE_ROLLBACK_COMPLETE", (
        f"an empty LogGroup should roll the update back, the stack ended {final['StackStatus']!r}"
    )
    failures = _failed_checks(cfn, stack_id)
    assert ("Writer", "/Resources/Writer/Properties/LoggingConfig/LogGroup") in [
        (f["LogicalResourceId"], f["ValidationPath"]) for f in failures
    ], f"no failed validation names Writer's LogGroup; failed validations were {failures!r}"

    # the refused update left the function logging where it did
    assert _log_group_of(lam, fn_name) == first, (
        f"after the refused update LogGroup reads {_log_group_of(lam, fn_name)!r}"
    )
    _invoke_and_find(lam, logs, fn_name, first)

    # restore: the same update naming the second group applies, and logs follow it
    cfn.update_stack(
        StackName=stack_id, TemplateBody=_body(fn_name, first, second, {"Ref": "SecondLogs"}),
        Capabilities=["CAPABILITY_IAM"],
    )
    _must_end(cfn, _await(ctx, cfn, stack_id), "UPDATE_COMPLETE")
    assert _log_group_of(lam, fn_name) == second, (
        f"after the legal update LogGroup reads {_log_group_of(lam, fn_name)!r}"
    )
    _invoke_and_find(lam, logs, fn_name, second)


def _log_group_of(lam, fn_name: str):
    return lam.get_function_configuration(FunctionName=fn_name)["LoggingConfig"].get("LogGroup")


def _invoke_and_find(lam, logs, fn_name: str, group: str, budget_s: float = 120.0) -> None:
    """Invoke with a fresh trace token and poll ``group`` until a log line carries it."""
    trace = uuid.uuid4().hex
    out = lam.invoke(FunctionName=fn_name, Payload=json.dumps({"trace": trace}).encode())
    body = json.loads(out["Payload"].read())
    assert "FunctionError" not in out and body == {"trace": trace}, (
        f"invoke returned {out.get('FunctionError')!r} with payload {body!r}"
    )
    deadline = time.monotonic() + budget_s
    while True:
        try:
            hits = logs.filter_log_events(logGroupName=group, filterPattern=f'"{trace}"')["events"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
            hits = []
        if any(f"trace {trace}" in h["message"] for h in hits):
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"no log line with the trace token reached the group in {budget_s}s")
        time.sleep(4)


def _failed_checks(cfn, stack_id: str) -> list[dict]:
    """The failed pre-deployment validations CloudFormation records for the stack."""
    found: list[dict] = []
    for page in cfn.get_paginator("describe_events").paginate(
        StackName=stack_id, Filters={"FailedEvents": True},
    ):
        for ev in page["OperationEvents"]:
            if ev.get("ValidationName"):
                found.append({k: ev.get(k) for k in (
                    "LogicalResourceId", "ValidationName", "ValidationPath", "ValidationStatus",
                )})
    return found


def _await(ctx, cfn, stack_id: str) -> dict:
    """Poll the stack until it leaves every *_IN_PROGRESS status."""
    left = ctx.time_left()
    budget = _STACK_WAIT_S if left is None else max(5.0, min(_STACK_WAIT_S, left - 10.0))
    deadline = time.monotonic() + budget
    while True:
        stack = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]
        if not stack["StackStatus"].endswith("_IN_PROGRESS"):
            return stack
        if time.monotonic() > deadline:
            raise AssertionError(f"stack still {stack['StackStatus']!r} after {budget:.0f}s")
        time.sleep(3)


def _must_end(cfn, stack: dict, want: str) -> None:
    if stack["StackStatus"] == want:
        return
    bad = [
        (e["LogicalResourceId"], e["ResourceStatus"])
        for page in cfn.get_paginator("describe_stack_events").paginate(StackName=stack["StackId"])
        for e in page["StackEvents"] if e["ResourceStatus"].endswith("_FAILED")
    ]
    raise AssertionError(f"stack ended {stack['StackStatus']!r}, expected {want!r}; failed: {bad!r}")


def _remove_stack(ctx, cfn, stack_id: str) -> None:
    """Delete the stack and wait for DELETE_COMPLETE; raises on any other end state."""
    try:
        stack = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ValidationError":
            return
        raise
    if stack["StackStatus"] == "DELETE_COMPLETE":
        return
    if stack["StackStatus"].endswith("_IN_PROGRESS"):
        _await(ctx, cfn, stack_id)
    cfn.delete_stack(StackName=stack_id)
    _must_end(cfn, _await(ctx, cfn, stack_id), "DELETE_COMPLETE")


def _purge_group(logs, name: str, *, clean_reads: int = 3, pause_s: float = 5.0,
                 budget_s: float = 150.0) -> None:
    """Delete ``name`` until it reads absent ``clean_reads`` times running; raises past the budget."""
    deadline = time.monotonic() + budget_s
    clean = 0
    while clean < clean_reads:
        groups = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in groups):
            clean = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            clean += 1
        if clean < clean_reads:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group kept reappearing for {budget_s}s")
            time.sleep(pause_s)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
