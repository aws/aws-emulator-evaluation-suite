"""deploy-lambda-permission-action-over-256-characters-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-lambda-permission-action-over-256-characters-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "lambda"]

_ACTION_MAX = 256
_GRANTED = "lambda:InvokeFunction"
_REGRANTED = "lambda:GetFunction"
# Matches the property's pattern lambda:[a-zA-Z]+ so length is the one broken rule.
_TOO_LONG = "lambda:" + "Q" * (_ACTION_MAX + 1 - len("lambda:"))
_STACK_WAIT_S = 360.0
_LABEL = [{"Key": "sim2real", "Value": CHECK}]
_SOURCE = "def handler(event, context):\n    return {'ok': True}\n"


def _body(fn_name: str, action: str) -> str:
    """A function plus one resource-policy statement granting ``action`` to the caller's account."""
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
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
                    "Tags": _LABEL,
                },
            },
            "Target": {
                "Type": "AWS::Lambda::Function",
                "Properties": {
                    "FunctionName": fn_name,
                    "Runtime": "python3.13",
                    "Handler": "index.handler",
                    "Role": {"Fn::GetAtt": ["ExecRole", "Arn"]},
                    "Code": {"ZipFile": _SOURCE},
                    "Tags": _LABEL,
                },
            },
            "Grant": {
                "Type": "AWS::Lambda::Permission",
                "Properties": {
                    "FunctionName": {"Ref": "Target"},
                    "Action": action,
                    "Principal": {"Ref": "AWS::AccountId"},
                },
            },
        },
    })


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:deploy",
    "concern:negative-classes",
    "plane:control",
)
def run(ctx) -> None:
    """A Permission Action one character past its 256-character limit fails the stack update and
    leaves the live resource policy as it was; a legal Action in the same update then applies.

    Reference:
    https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-lambda-permission.html
    """
    cfn = ctx.client("cloudformation")
    lam = ctx.client("lambda")
    fn_name = ctx.unique_name("sim2real-xsvc-permlen-")
    stack_name = ctx.unique_name("sim2real-xsvc-permlen-stk-")
    assert len(_TOO_LONG) == _ACTION_MAX + 1, f"refused Action is {len(_TOO_LONG)} chars"

    stack_id = cfn.create_stack(
        StackName=stack_name, TemplateBody=_body(fn_name, _GRANTED),
        Capabilities=["CAPABILITY_IAM"], Tags=_LABEL,
    )["StackId"]
    ctx.on_cleanup(lambda sid=stack_id: _remove_stack(ctx, cfn, sid))
    _must_end(cfn, _await(ctx, cfn, stack_id), "CREATE_COMPLETE")

    # positive control: the legal grant is live in the function's resource policy
    before = _grants(lam, fn_name)
    assert [g["Action"] for g in before] == [_GRANTED], (
        f"after create the policy should hold one {_GRANTED!r} statement, held {before!r}"
    )
    want_principal = {"AWS": f"arn:aws:iam::{ctx.account}:root"}
    assert before[0]["Principal"] == want_principal, (
        f"statement principal is {before[0]['Principal']!r}, expected the caller account root"
    )

    # break one thing: the Action grows to 257 characters
    cfn.update_stack(
        StackName=stack_id, TemplateBody=_body(fn_name, _TOO_LONG), Capabilities=["CAPABILITY_IAM"],
    )
    final = _await(ctx, cfn, stack_id)
    assert final["StackStatus"] == "UPDATE_ROLLBACK_COMPLETE", (
        f"an over-long Action should roll the update back, the stack ended {final['StackStatus']!r}"
    )
    failures = _failed_checks(cfn, stack_id)
    assert ("Grant", "/Resources/Grant/Properties/Action") in [
        (f["LogicalResourceId"], f["ValidationPath"]) for f in failures
    ], f"no failed validation names Grant's Action; failed validations were {failures!r}"
    assert {f["ValidationStatus"] for f in failures} == {"FAILED"}, (
        f"validation statuses were {[f['ValidationStatus'] for f in failures]!r}, expected FAILED"
    )

    # the refused update changed nothing in Lambda
    after = _grants(lam, fn_name)
    assert after == before, f"the refused update altered the resource policy: {before!r} -> {after!r}"

    # restore: the same update with a legal Action applies and replaces the statement
    cfn.update_stack(
        StackName=stack_id, TemplateBody=_body(fn_name, _REGRANTED), Capabilities=["CAPABILITY_IAM"],
    )
    _must_end(cfn, _await(ctx, cfn, stack_id), "UPDATE_COMPLETE")
    regranted = _poll_grants(lam, fn_name, [_REGRANTED])
    assert regranted[0]["Principal"] == want_principal, (
        f"the new statement's principal is {regranted[0]['Principal']!r}"
    )


def _grants(lam, fn_name: str) -> list[dict]:
    """The statements of the function's resource policy, as Action and Principal."""
    doc = json.loads(lam.get_policy(FunctionName=fn_name)["Policy"])
    return [{"Action": s["Action"], "Principal": s["Principal"], "Sid": s["Sid"]}
            for s in doc["Statement"]]


def _poll_grants(lam, fn_name: str, actions: list[str], budget_s: float = 60.0) -> list[dict]:
    """Read the policy until its actions are ``actions``; the policy read is eventually consistent."""
    deadline = time.monotonic() + budget_s
    while True:
        seen = _grants(lam, fn_name)
        if [g["Action"] for g in seen] == actions:
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"policy actions never became {actions!r}; last read {seen!r}")
        time.sleep(3)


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


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
