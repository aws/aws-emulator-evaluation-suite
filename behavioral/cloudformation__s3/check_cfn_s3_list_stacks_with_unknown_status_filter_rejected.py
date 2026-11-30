"""cfn-s3-list-stacks-with-unknown-status-filter-rejected."""

from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "cfn-s3-list-stacks-with-unknown-status-filter-rejected"
GROUP = "negative-classes"
SERVICES = ["cloudformation", "s3"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListStacks voids the whole StackStatusFilter when one of several values is an unknown
    status, with the exact enum-constraint message quoting every value in the order given. The
    two real statuses, the positive control, still find the stack.
    """
    cfn = ctx.client("cloudformation")
    tok = ctx.unique_name("sim2real-cfns3-flt-")
    stack = f"{tok}-s"
    _launch(ctx, stack, _template({"Data": {"Type": "AWS::S3::Bucket"}}))
    assert _settle(cfn, stack) == "CREATE_COMPLETE", "the stack did not create"

    # Positive control: the two real statuses find the stack.
    assert _active_stacks(cfn, tok) == [stack], (
        f"ListStacks({list(_ACTIVE)!r}) did not return {stack!r}: {_active_stacks(cfn, tok)!r}"
    )

    # One unknown value beside a valid one voids the whole filter.
    got = _error(lambda: cfn.list_stacks(StackStatusFilter=_MIXED_FILTER))
    assert got == ("ValidationError", _MIXED_FILTER_MESSAGE), (
        f"a valid value beside an unknown one raised {got!r}, "
        f"expected the enum message for {_MIXED_FILTER!r}"
    )

    # Reordering the same two values reorders the quoted value too: not sorted, not deduplicated.
    got = _error(lambda: cfn.list_stacks(StackStatusFilter=_REORDERED_FILTER))
    assert got == ("ValidationError", _REORDERED_FILTER_MESSAGE), (
        f"reordering raised {got!r}, expected the enum message for {_REORDERED_FILTER!r}"
    )


#: The stack statuses the task counts as ACTIVE — exactly the two its derivation filters on.
_ACTIVE = ("CREATE_COMPLETE", "UPDATE_COMPLETE")

#: The stack create/delete poll. Over 300, so the suite's re-validation ceiling is lifted to fit a
#: stack round trip that rolls back or tears down a bucket.
_STACK_DEADLINE_S = 600

#: The StackStatus enum, in the order CloudFormation's own enum-constraint message lists it in
#: (confirmed against a live ValidationError, not the model's declaration order).
_STACK_STATUS_ENUM = (
    "REVIEW_IN_PROGRESS, CREATE_FAILED, UPDATE_ROLLBACK_FAILED, UPDATE_ROLLBACK_IN_PROGRESS, "
    "CREATE_IN_PROGRESS, IMPORT_ROLLBACK_IN_PROGRESS, UPDATE_ROLLBACK_COMPLETE_CLEANUP_IN_PROGRESS, "
    "ROLLBACK_IN_PROGRESS, IMPORT_IN_PROGRESS, DELETE_COMPLETE, UPDATE_COMPLETE, UPDATE_IN_PROGRESS, "
    "DELETE_FAILED, IMPORT_COMPLETE, UPDATE_FAILED, DELETE_IN_PROGRESS, ROLLBACK_COMPLETE, "
    "ROLLBACK_FAILED, IMPORT_ROLLBACK_COMPLETE, UPDATE_COMPLETE_CLEANUP_IN_PROGRESS, CREATE_COMPLETE, "
    "IMPORT_ROLLBACK_FAILED, UPDATE_ROLLBACK_COMPLETE"
)

_MIXED_FILTER = ["CREATE_COMPLETE", "ACTIVE"]
_REORDERED_FILTER = ["ACTIVE", "CREATE_COMPLETE"]

_MIXED_FILTER_MESSAGE = (
    f"1 validation error detected: Value '[{', '.join(_MIXED_FILTER)}]' at 'stackStatusFilter' "
    f"failed to satisfy constraint: Member must satisfy constraint: [Member must satisfy enum "
    f"value set: [{_STACK_STATUS_ENUM}]]"
)
_REORDERED_FILTER_MESSAGE = (
    f"1 validation error detected: Value '[{', '.join(_REORDERED_FILTER)}]' at 'stackStatusFilter' "
    f"failed to satisfy constraint: Member must satisfy constraint: [Member must satisfy enum "
    f"value set: [{_STACK_STATUS_ENUM}]]"
)

def _template(resources: dict, outputs: dict | None = None) -> str:
    body: dict = {"AWSTemplateFormatVersion": "2010-09-09", "Resources": resources}
    if outputs:
        body["Outputs"] = outputs
    return json.dumps(body)

def _poll(probe, predicate, *, timeout_s=120.0, interval_s=3.0, description="condition"):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")

def _error(fn) -> tuple[str, str]:
    """The (code, message) fn() raises; raises itself when the call SUCCEEDS, because real AWS
    rejects it and an emulator accepting it is the finding."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"]
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")

def _stack_status(cfn, stack: str) -> str:
    from botocore.exceptions import ClientError

    try:
        stacks = cfn.describe_stacks(StackName=stack)["Stacks"]
    except ClientError as exc:
        if "does not exist" in str(exc):
            return "GONE"
        raise
    return stacks[0]["StackStatus"]

def _settle(cfn, stack: str) -> str:
    """Poll until the stack leaves every *_IN_PROGRESS state and return where it landed."""
    return _poll(lambda: _stack_status(cfn, stack), lambda s: not s.endswith("_IN_PROGRESS"),
                 timeout_s=float(_STACK_DEADLINE_S), interval_s=4.0,
                 description=f"stack {stack} settled")

def _launch(ctx, stack: str, body: str, *, cfn=None, params: dict | None = None) -> str:
    """create_stack asynchronously with its delete registered on the very next statement; returns
    the StackId. The net raises when the delete does not reach GONE."""
    cfn = cfn or ctx.client("cloudformation")

    def _delete_net() -> None:
        cfn.delete_stack(StackName=stack)
        status = _poll(lambda: _stack_status(cfn, stack),
                       lambda s: s in ("GONE", "DELETE_FAILED"),
                       timeout_s=float(_STACK_DEADLINE_S), interval_s=5.0,
                       description=f"stack {stack} deleted")
        if status != "GONE":
            raise AssertionError(f"stack {stack} delete reached {status!r}, expected GONE")

    stack_id = cfn.create_stack(
        StackName=stack, TemplateBody=body,
        Parameters=[{"ParameterKey": k, "ParameterValue": v} for k, v in (params or {}).items()],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["StackId"]
    ctx.on_cleanup(_delete_net)
    return stack_id

def _active_stacks(cfn, prefix: str) -> list[str]:
    """The task's first step, scoped to this check's own stacks: the account is shared, so every
    other stack in it is someone else's estate and not part of the answer."""
    names: list[str] = []
    for page in cfn.get_paginator("list_stacks").paginate(StackStatusFilter=list(_ACTIVE)):
        names.extend(s["StackName"] for s in page["StackSummaries"]
                     if s["StackName"].startswith(prefix))
    return sorted(names)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
