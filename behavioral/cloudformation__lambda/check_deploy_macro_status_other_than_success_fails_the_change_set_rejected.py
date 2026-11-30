"""deploy-macro-status-other-than-success-fails-the-change-set-rejected."""

from __future__ import annotations

import hashlib
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-macro-status-other-than-success-fails-the-change-set-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "lambda"]

# The macro answers with the status the transform's Answer parameter names, and stamps the
# fragment with the sha256 of Marker so a processed template proves the fragment was adopted.
_MACRO_SOURCE = """\
import hashlib


def handler(event, context):
    params = event.get("params") or {}
    fragment = dict(event["fragment"])
    fragment["Metadata"] = {"MarkerDigest": hashlib.sha256(params["Marker"].encode()).hexdigest()}
    return {"requestId": event["requestId"], "status": params["Answer"], "fragment": fragment}
"""

_SETTLING_CHANGE_SET = ("CREATE_PENDING", "CREATE_IN_PROGRESS")


def _teardown(undo, *gone_codes: str):
    """Run ``undo``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in gone_codes:
                return
            raise

    return run_undo


def _wait_budget(ctx, floor_s: float = 60.0) -> float:
    left = ctx.time_left()
    return max(floor_s, (left if left is not None else 900.0) - 120.0)


def _settled_status(cfn, stack_id: str, budget_s: float) -> str:
    """Poll a stack until its status no longer ends in _IN_PROGRESS."""
    deadline = time.monotonic() + budget_s
    while True:
        status = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if not status.endswith("_IN_PROGRESS"):
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack still {status!r} after {budget_s:.0f}s")
        time.sleep(2)


def _remove_stack(cfn, stack_id: str, budget_s: float = 300.0) -> None:
    """Delete a stack by id and wait for DELETE_COMPLETE; DELETE_FAILED raises."""
    cfn.delete_stack(StackName=stack_id)
    deadline = time.monotonic() + budget_s
    while True:
        status = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status == "DELETE_COMPLETE":
            return
        if status == "DELETE_FAILED" or time.monotonic() > deadline:
            raise AssertionError(f"stack delete stopped at {status!r}, expected DELETE_COMPLETE")
        time.sleep(2)


def _reap_log_group(logs, name: str, budget_s: float = 60.0) -> None:
    """Delete ``name`` until three reads in a row find it absent; raise if it keeps returning."""
    deadline = time.monotonic() + budget_s
    clean = 0
    while clean < 3:
        found = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in found):
            clean = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            clean += 1
        if clean < 3:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group {name!r} kept reappearing for {budget_s:.0f}s")
            time.sleep(2)


def _registration(macro: str, function: str) -> str:
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "MacroRole": {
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
                },
            },
            "MacroFunction": {
                "Type": "AWS::Lambda::Function",
                "Properties": {
                    "FunctionName": function,
                    "Runtime": "python3.13",
                    "Handler": "index.handler",
                    "Role": {"Fn::GetAtt": ["MacroRole", "Arn"]},
                    "Timeout": 20,
                    "Code": {"ZipFile": _MACRO_SOURCE},
                },
            },
            "Macro": {
                "Type": "AWS::CloudFormation::Macro",
                "Properties": {"Name": macro, "FunctionName": {"Fn::GetAtt": ["MacroFunction", "Arn"]}},
            },
        },
    })


def _consumer(macro: str, answer: str, marker: str) -> str:
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Handle": {
                "Type": "AWS::CloudFormation::WaitConditionHandle",
                "Fn::Transform": {
                    "Name": macro,
                    "Parameters": {"Answer": answer, "Marker": marker},
                },
            },
        },
    })


def _propose(ctx, cfn, macro: str, answer: str, marker: str):
    """Create a CREATE change set over the transform; return (stack id, change set id, status)."""
    stack = ctx.unique_name("sim2real-xsvc-mstat-")
    made = cfn.create_change_set(
        StackName=stack,
        ChangeSetName="proposal",
        ChangeSetType="CREATE",
        TemplateBody=_consumer(macro, answer, marker),
        Capabilities=["CAPABILITY_AUTO_EXPAND"],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    stack_id, change_set_id = made["StackId"], made["Id"]
    ctx.on_cleanup(_teardown(lambda sid=stack_id: _remove_stack(cfn, sid), "ValidationError"))
    deadline = time.monotonic() + _wait_budget(ctx)
    while True:
        status = cfn.describe_change_set(ChangeSetName=change_set_id)["Status"]
        if status not in _SETTLING_CHANGE_SET:
            return stack_id, change_set_id, status
        if time.monotonic() > deadline:
            raise AssertionError(f"change set for Answer={answer!r} still {status!r}")
        time.sleep(2)


def _processed_digest(cfn, **where) -> object:
    body = cfn.get_template(TemplateStage="Processed", **where)["TemplateBody"]
    doc = json.loads(body) if isinstance(body, str) else body
    return doc["Resources"]["Handle"].get("Metadata", {}).get("MarkerDigest")


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CloudFormation adopts a macro's fragment only when its status is success, in any case;
    any other status fails the change set, which then cannot be executed.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/template-macros-author.html
    """
    cfn = ctx.client("cloudformation")
    logs = ctx.client("logs")

    base = ctx.unique_name("sim2real-xsvc-mreg-")
    function = f"{base}-fn"
    macro = "Status" + base.rsplit("-", 1)[1]  # macro names allow [A-Za-z0-9] only
    marker = ctx.unique_name("marker-")
    want = hashlib.sha256(marker.encode()).hexdigest()

    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{function}"))
    reg_id = cfn.create_stack(
        StackName=base,
        TemplateBody=_registration(macro, function),
        Capabilities=["CAPABILITY_IAM"],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["StackId"]
    ctx.on_cleanup(_teardown(lambda: _remove_stack(cfn, reg_id), "ValidationError"))
    status = _settled_status(cfn, reg_id, _wait_budget(ctx))
    assert status == "CREATE_COMPLETE", f"macro registration ended in {status!r}"

    ok_stack, ok_set, status = _propose(ctx, cfn, macro, "SUCCESS", marker)
    assert status == "CREATE_COMPLETE", f"Answer='SUCCESS' change set ended {status!r}"
    got = _processed_digest(cfn, ChangeSetName=ok_set)
    assert got == want, f"processed template MarkerDigest was {got!r}, expected {want!r}"
    cfn.execute_change_set(ChangeSetName=ok_set)
    status = _settled_status(cfn, ok_stack, _wait_budget(ctx))
    assert status == "CREATE_COMPLETE", f"executing the SUCCESS change set ended in {status!r}"
    handle = cfn.describe_stack_resource(StackName=ok_stack, LogicalResourceId="Handle")
    assert handle["StackResourceDetail"]["ResourceStatus"] == "CREATE_COMPLETE", handle
    got = _processed_digest(cfn, StackName=ok_stack)
    assert got == want, f"deployed stack's processed MarkerDigest was {got!r}, expected {want!r}"

    bad_stack, bad_set, status = _propose(ctx, cfn, macro, "failure", marker)
    assert status == "FAILED", f"Answer='failure' change set ended {status!r}, expected FAILED"
    described = cfn.describe_change_set(ChangeSetName=bad_set)
    assert described["ExecutionStatus"] == "UNAVAILABLE", (
        f"failed change set ExecutionStatus was {described['ExecutionStatus']!r}"
    )
    assert described.get("Changes", []) == [], f"failed change set lists {described['Changes']!r}"
    try:
        cfn.execute_change_set(ChangeSetName=bad_set)
    except ClientError as exc:
        refused = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    else:
        raise AssertionError("executing the failed change set was accepted")
    assert refused == (
        "InvalidChangeSetStatus",
        f"ChangeSet [{bad_set}] cannot be executed in its current status of [FAILED]",
    ), f"executing the failed change set returned {refused!r}"
    left = cfn.describe_stacks(StackName=bad_stack)["Stacks"][0]["StackStatus"]
    assert left == "REVIEW_IN_PROGRESS", f"stack behind the failed change set is {left!r}"
    resources = cfn.describe_stack_resources(StackName=bad_stack)["StackResources"]
    assert resources == [], f"stack behind the failed change set holds {resources!r}"

    _, low_set, status = _propose(ctx, cfn, macro, "success", marker)
    assert status == "CREATE_COMPLETE", f"Answer='success' change set ended {status!r}"
    got = _processed_digest(cfn, ChangeSetName=low_set)
    assert got == want, f"lower-case success processed MarkerDigest was {got!r}, expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
