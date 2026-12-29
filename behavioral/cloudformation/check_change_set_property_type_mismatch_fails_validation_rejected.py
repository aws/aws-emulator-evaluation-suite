"""change-set-property-type-mismatch-fails-validation-rejected."""

from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "change-set-property-type-mismatch-fails-validation-rejected"
GROUP = "validation"
SERVICES = ["cloudformation"]

_TAGS = [{"Key": "sim2real", "Value": CHECK}]


def _template(retention) -> str:
    """Two queues: Archive always well formed, Inbox with the given retention value."""
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Archive": {"Type": "AWS::SQS::Queue", "Properties": {"MessageRetentionPeriod": 1209600}},
            "Inbox": {"Type": "AWS::SQS::Queue", "Properties": {"MessageRetentionPeriod": retention}},
        },
    })


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _drop_stack(cfn, stack_id: str) -> None:
    """Delete the stack and poll it to DELETE_COMPLETE."""
    cfn.delete_stack(StackName=stack_id)
    deadline = time.monotonic() + 180
    while True:
        status = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status == "DELETE_COMPLETE":
            return
        if status == "DELETE_FAILED" or time.monotonic() > deadline:
            raise AssertionError(f"stack teardown ended {status!r}")
        time.sleep(2)


def _settled(cfn, cs_arn: str, budget_s: float) -> dict:
    """Poll a change set until CREATE_COMPLETE or FAILED; return its description."""
    deadline = time.monotonic() + budget_s
    while True:
        desc = cfn.describe_change_set(ChangeSetName=cs_arn)
        if desc["Status"] in ("CREATE_COMPLETE", "FAILED"):
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"change set still {desc['Status']!r} after {budget_s:.0f}s")
        time.sleep(2)


def _events(cfn, cs_arn: str, **extra) -> list:
    """Every DescribeEvents row for the change set, across pages."""
    rows, token = [], None
    while True:
        page = cfn.describe_events(ChangeSetName=cs_arn, **extra, **({"NextToken": token} if token else {}))
        rows.extend(page["OperationEvents"])
        token = page.get("NextToken")
        if not token:
            return rows


def _open(ctx, cfn, retention) -> tuple[str, str]:
    """A CREATE change set for a fresh stack; the stack's delete is registered at once."""
    stack_name = ctx.unique_name("sim2real-cfn-typeval-")
    made = cfn.create_change_set(
        StackName=stack_name, ChangeSetName="plan", ChangeSetType="CREATE",
        TemplateBody=_template(retention), Tags=_TAGS)
    ctx.on_cleanup(_teardown(lambda s=made["StackId"]: _drop_stack(cfn, s), "ValidationError"))
    assert re.fullmatch(
        rf"arn:aws[-a-z]*:cloudformation:{re.escape(ctx.region)}:{ctx.account}:changeSet/plan/[0-9a-f-]+",
        made["Id"]), f"CreateChangeSet returned id {made['Id']!r}"
    return made["StackId"], made["Id"]


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A change set whose one queue gives a string for an integer property fails pre-deployment
    validation with a single FAILED validation event pinned to that property, and creates nothing;
    the same template with an integer there yields an available change set with no failed event.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/validate-stack-deployments.html"""
    cfn = ctx.client("cloudformation")

    stack_id, cs_arn = _open(ctx, cfn, "three-days")
    desc = _settled(cfn, cs_arn, 180.0)
    assert (desc["Status"], desc["ExecutionStatus"]) == ("FAILED", "UNAVAILABLE"), (
        f"the change set with a string retention ended {(desc['Status'], desc['ExecutionStatus'])!r}")

    rows = _events(cfn, cs_arn)
    failed = [e for e in rows if e.get("EventType") == "VALIDATION_ERROR"]
    assert len(failed) == 1, f"expected one VALIDATION_ERROR row, got {failed!r}"
    got = {k: failed[0].get(k) for k in (
        "OperationType", "LogicalResourceId", "ResourceType", "ValidationName",
        "ValidationFailureMode", "ValidationStatus", "ValidationPath", "StackId")}
    want = {"OperationType": "CREATE_CHANGESET", "LogicalResourceId": "Inbox",
            "ResourceType": "AWS::SQS::Queue", "ValidationName": "PROPERTY_VALIDATION",
            "ValidationFailureMode": "FAIL", "ValidationStatus": "FAILED",
            "ValidationPath": "/Resources/Inbox/Properties/MessageRetentionPeriod",
            "StackId": stack_id}
    assert got == want, f"the validation row read {got!r}, expected {want!r}"
    finals = {e.get("OperationStatus") for e in rows if e.get("EventType") == "STACK_EVENT"}
    assert "FAILED" in finals and "SUCCEEDED" not in finals, (
        f"the change set operation's stack events carried statuses {sorted(map(str, finals))!r}")

    only_failed = _events(cfn, cs_arn, Filters={"FailedEvents": True})
    assert failed[0]["EventId"] in {e["EventId"] for e in only_failed}, (
        f"the FailedEvents filter dropped the validation row: {only_failed!r}")
    assert "IN_PROGRESS" not in {e.get("OperationStatus") for e in only_failed}, (
        f"the FailedEvents filter kept an in-progress row: {only_failed!r}")

    stack = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
    assert stack == "REVIEW_IN_PROGRESS", f"the stack behind the failed change set is {stack!r}"
    held = cfn.describe_stack_resources(StackName=stack_id)["StackResources"]
    assert held == [], f"the failed change set left stack resources {held!r}"

    ok_stack, ok_arn = _open(ctx, cfn, 259200)
    ok = _settled(cfn, ok_arn, 180.0)
    assert (ok["Status"], ok["ExecutionStatus"]) == ("CREATE_COMPLETE", "AVAILABLE"), (
        f"the integer-retention change set ended {(ok['Status'], ok['ExecutionStatus'])!r}")
    planned = sorted((c["ResourceChange"]["LogicalResourceId"], c["ResourceChange"]["Action"])
                     for c in ok["Changes"])
    assert planned == [("Archive", "Add"), ("Inbox", "Add")], f"the control planned {planned!r}"
    ok_failed = _events(cfn, ok_arn, Filters={"FailedEvents": True})
    assert ok_failed == [], f"the control change set carried failed rows: {ok_failed!r}"
    assert ok_stack != stack_id, "both change sets landed on one stack"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
