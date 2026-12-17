"""list-stack-refactors-item-agrees-with-describe-and-filter."""
from __future__ import annotations

import json
import re
import time

from behavioral_harness import tags

CHECK = "list-stack-refactors-item-agrees-with-describe-and-filter"
GROUP = "stack-refactoring"
SERVICES = ["cloudformation"]

_SHARED = (
    "Description", "ExecutionStatus", "ExecutionStatusReason", "StackRefactorId", "Status",
    "StatusReason",
)


def _body(logical_id: str) -> str:
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {logical_id: {"Type": "AWS::SNS::Topic", "Properties": {"DisplayName": "refactor"}}},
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


def _refactor_settled(cfn, refactor_id: str, *, budget_s: float = 240.0) -> dict:
    deadline = time.monotonic() + budget_s
    while True:
        described = cfn.describe_stack_refactor(StackRefactorId=refactor_id)
        if described["Status"] in ("CREATE_COMPLETE", "CREATE_FAILED"):
            return described
        if time.monotonic() > deadline:
            raise AssertionError(f"stack refactor still {described['Status']!r} after {budget_s}s")
        time.sleep(2)


def _listed(cfn, refactor_id: str, statuses: list) -> list:
    rows, token = [], None
    while True:
        kwargs = {"ExecutionStatusFilter": statuses, **({"NextToken": token} if token else {})}
        page = cfn.list_stack_refactors(**kwargs)
        rows.extend(s for s in page.get("StackRefactorSummaries", [])
                    if s["StackRefactorId"] == refactor_id)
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


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An unexecuted stack refactor is listed under ExecutionStatusFilter AVAILABLE with the fields
    DescribeStackRefactor reports, and is left out under EXECUTE_COMPLETE."""
    cfn = ctx.client("cloudformation")
    stack_name = ctx.unique_name("sim2real-rf-agree-")
    stack_id = cfn.create_stack(
        StackName=stack_name, TemplateBody=_body("Before"),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["StackId"]
    ctx.on_cleanup(lambda sid=stack_id: _drop_stack(cfn, sid))
    created = _stack_status(cfn, stack_id)
    assert created == "CREATE_COMPLETE", f"stack reached {created!r}, not CREATE_COMPLETE"

    description = f"renames Before to After in {stack_name}"
    refactor_id = cfn.create_stack_refactor(
        Description=description,
        StackDefinitions=[{"StackName": stack_name, "TemplateBody": _body("After")}],
        ResourceMappings=[{
            "Source": {"StackName": stack_name, "LogicalResourceId": "Before"},
            "Destination": {"StackName": stack_name, "LogicalResourceId": "After"},
        }],
    )["StackRefactorId"]
    assert re.fullmatch(r"[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}", refactor_id), (
        f"StackRefactorId is not a lowercase UUID: {re.sub(r'[0-9a-f]', 'x', refactor_id)!r}"
    )
    described = _refactor_settled(cfn, refactor_id)
    assert described["Status"] == "CREATE_COMPLETE", (
        f"stack refactor reached {described['Status']!r}, not CREATE_COMPLETE"
    )
    assert described["ExecutionStatus"] == "AVAILABLE", (
        f"an unexecuted stack refactor reported ExecutionStatus {described['ExecutionStatus']!r}"
    )
    assert described["Description"] == description, (
        f"DescribeStackRefactor returned Description {described.get('Description')!r}"
    )

    rows = _until_present(lambda: _listed(cfn, refactor_id, ["AVAILABLE"]))
    assert len(rows) == 1, f"ListStackRefactors under AVAILABLE listed the refactor {len(rows)} times"
    for member in _SHARED:
        assert rows[0].get(member) == described.get(member), (
            f"{member}: ListStackRefactors has {rows[0].get(member)!r}, "
            f"DescribeStackRefactor has {described.get(member)!r}"
        )

    excluded = _listed(cfn, refactor_id, ["EXECUTE_COMPLETE"])
    assert excluded == [], (
        f"ListStackRefactors under EXECUTE_COMPLETE listed an AVAILABLE refactor: {excluded!r}"
    )

    # Creating the refactor leaves the stack untouched: the resource keeps its old logical id.
    held = {r["LogicalResourceId"] for r in cfn.describe_stack_resources(
        StackName=stack_id)["StackResources"]}
    assert held == {"Before"}, f"an unexecuted refactor renamed the stack's resources: {sorted(held)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
