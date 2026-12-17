"""list-stack-sets-status-filter-rejects-unknown-value."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'list-stack-sets-status-filter-rejects-unknown-value'
GROUP = 'stack-set-listing'
SERVICES = ['cloudformation']

_BODY = json.dumps({
    "Description": "Status filter subject",
    "Resources": {"Anchor": {"Type": "AWS::CloudFormation::WaitConditionHandle"}},
})


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the listing succeeded: {result!r}")


def _statuses(cfn, status: str, name: str) -> list[str]:
    """Every summary status the ``status`` listing reports for stack set ``name``."""
    found = []
    for page in cfn.get_paginator("list_stack_sets").paginate(
        Status=status, PaginationConfig={"PageSize": 100}
    ):
        found += [s["Status"] for s in page["Summaries"] if s["StackSetName"] == name]
    return found


def _listed(cfn, status: str, name: str, want: list[str]) -> list[str]:
    """Poll the ``status`` listing until it reports ``want`` for ``name``; return the last read."""
    seen: list[str] = []
    for _ in range(10):
        seen = _statuses(cfn, status, name)
        if seen == want:
            return seen
        time.sleep(2)
    return seen


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListStackSets filters on ACTIVE or DELETED only: any other Status, a lowercase one included,
    is refused, while the two valid filters place a stack set under ACTIVE and, once it is deleted,
    under DELETED.
    """
    cfn = ctx.client("cloudformation")
    name = ctx.unique_name("sim2real-behav-ssfilter-")

    cfn.create_stack_set(
        StackSetName=name,
        TemplateBody=_BODY,
        PermissionModel="SELF_MANAGED",
        Tags=[{"Key": "sim2real", "Value": "stack-set-status-filter"}],
    )
    ctx.on_cleanup(_teardown(lambda: cfn.delete_stack_set(StackSetName=name),
                             "StackSetNotFoundException"))

    active = _listed(cfn, "ACTIVE", name, ["ACTIVE"])
    assert active == ["ACTIVE"], f"the ACTIVE listing reported {active!r} for the new stack set"

    for bad in ("PAUSED", "active"):
        got = _refusal(lambda bad=bad: cfn.list_stack_sets(Status=bad))
        want = (
            "ValidationError",
            f"1 validation error detected: Value '{bad}' at 'status' failed to satisfy "
            "constraint: Member must satisfy enum value set: [ACTIVE, DELETED]",
        )
        assert got == want, f"Status={bad!r} was refused with {got!r}, expected {want!r}"

    still = cfn.describe_stack_set(StackSetName=name)["StackSet"]["Status"]
    assert still == "ACTIVE", f"after the refused listings the stack set reads {still!r}"

    cfn.delete_stack_set(StackSetName=name)
    deleted = _listed(cfn, "DELETED", name, ["DELETED"])
    assert deleted == ["DELETED"], f"the DELETED listing reported {deleted!r} after the delete"
    gone = _listed(cfn, "ACTIVE", name, [])
    assert gone == [], f"the ACTIVE listing still reported {gone!r} after the delete"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
