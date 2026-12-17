"""list-change-sets-summary-agrees-with-describe-change-set."""
from __future__ import annotations

import datetime
import json
import re
import time

from behavioral_harness import tags

CHECK = "list-change-sets-summary-agrees-with-describe-change-set"
GROUP = "change-sets"
SERVICES = ["cloudformation"]

_SHARED = (
    "ChangeSetId", "ChangeSetName", "CreationTime", "Description", "ExecutionStatus",
    "IncludeNestedStacks", "ParentChangeSetId", "RootChangeSetId", "StackId", "StackName",
    "Status",
)


def _body(*handles: str) -> str:
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {h: {"Type": "AWS::CloudFormation::WaitConditionHandle"} for h in handles},
    })


def _stack_status(cfn, stack_id: str, *, budget_s: float = 240.0) -> str:
    """Poll a stack until its status no longer ends in _IN_PROGRESS."""
    deadline = time.monotonic() + budget_s
    while True:
        status = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if not status.endswith("_IN_PROGRESS"):
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack still {status!r} after {budget_s}s")
        time.sleep(2)


def _drop_stack(cfn, stack_id: str) -> None:
    cfn.delete_stack(StackName=stack_id)
    status = _stack_status(cfn, stack_id)
    if status != "DELETE_COMPLETE":
        raise AssertionError(f"stack teardown ended {status!r}, not DELETE_COMPLETE")


def _change_set_status(cfn, change_set_id: str, *, budget_s: float = 180.0) -> dict:
    deadline = time.monotonic() + budget_s
    while True:
        described = cfn.describe_change_set(ChangeSetName=change_set_id)
        if described["Status"] in ("CREATE_COMPLETE", "FAILED"):
            return described
        if time.monotonic() > deadline:
            raise AssertionError(f"change set still {described['Status']!r} after {budget_s}s")
        time.sleep(2)


def _listed(cfn, stack_id: str, change_set_id: str) -> list:
    rows, token = [], None
    while True:
        kwargs = {"StackName": stack_id, **({"NextToken": token} if token else {})}
        page = cfn.list_change_sets(**kwargs)
        rows.extend(s for s in page.get("Summaries", []) if s["ChangeSetId"] == change_set_id)
        token = page.get("NextToken")
        if not token:
            return rows


def _until_present(read, *, budget_s: float = 60.0):
    """Re-read a listing until it shows the item: a list read just after a write may lag."""
    deadline = time.monotonic() + budget_s
    while True:
        rows = read()
        if rows or time.monotonic() > deadline:
            return rows
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """The ListChangeSets summary of a pending update change set carries the same id, name,
    description, statuses, stack and creation time that DescribeChangeSet reports for it."""
    cfn = ctx.client("cloudformation")
    stack_name = ctx.unique_name("sim2real-cs-agree-")
    stack_id = cfn.create_stack(
        StackName=stack_name, TemplateBody=_body("First"),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["StackId"]
    ctx.on_cleanup(lambda sid=stack_id: _drop_stack(cfn, sid))
    created = _stack_status(cfn, stack_id)
    assert created == "CREATE_COMPLETE", f"stack reached {created!r}, not CREATE_COMPLETE"

    cs_name = ctx.unique_name("sim2real-cs-")
    description = f"adds a second handle to {stack_name}"
    cs_id = cfn.create_change_set(
        StackName=stack_id, ChangeSetName=cs_name, ChangeSetType="UPDATE",
        TemplateBody=_body("First", "Second"), Description=description,
    )["Id"]
    # A change set is deleted with its stack; the stack teardown above covers it.
    shape = rf"arn:aws[a-z-]*:cloudformation:{ctx.region}:{ctx.account}:changeSet/{re.escape(cs_name)}/[0-9a-f-]{{36}}"
    assert re.fullmatch(shape, cs_id), (
        f"CreateChangeSet Id is not a changeSet ARN: {re.sub(r'[0-9a-f]', 'x', cs_id.replace(cs_name, '<name>'))!r}"
    )
    described = _change_set_status(cfn, cs_id)
    assert described["Status"] == "CREATE_COMPLETE", (
        f"change set reached {described['Status']!r}, not CREATE_COMPLETE"
    )
    assert described["ExecutionStatus"] == "AVAILABLE", (
        f"an unexecuted change set reported ExecutionStatus {described['ExecutionStatus']!r}"
    )
    assert described["Description"] == description, (
        f"DescribeChangeSet returned Description {described.get('Description')!r}"
    )

    rows = _until_present(lambda: _listed(cfn, stack_id, cs_id))
    assert len(rows) == 1, f"ListChangeSets listed the change set {len(rows)} times"
    summary = rows[0]
    for read, row in (("ListChangeSets", summary), ("DescribeChangeSet", described)):
        assert isinstance(row.get("CreationTime"), datetime.datetime), (
            f"{read} has CreationTime {row.get('CreationTime')!r}, not a timestamp"
        )
        assert row.get("ChangeSetId") == cs_id, f"{read} names a ChangeSetId other than the created one"
        assert row.get("StackId") == stack_id, f"{read} names a StackId other than the one CreateStack returned"
    for member in _SHARED:
        assert summary.get(member) == described.get(member), (
            f"{member}: ListChangeSets has {summary.get(member)!r}, "
            f"DescribeChangeSet has {described.get(member)!r}"
        )
    assert summary["ChangeSetName"] == cs_name, f"listed name {summary['ChangeSetName']!r}"
    assert summary["StackName"] == stack_name, f"listed stack name {summary['StackName']!r}"
    assert summary["StackId"] == stack_id, "listed StackId differs from the one CreateStack returned"

    # The pending change set changes nothing: the stack still holds only its first handle.
    held = {r["LogicalResourceId"] for r in cfn.describe_stack_resources(
        StackName=stack_id)["StackResources"]}
    assert held == {"First"}, f"an unexecuted change set altered the stack's resources: {sorted(held)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
