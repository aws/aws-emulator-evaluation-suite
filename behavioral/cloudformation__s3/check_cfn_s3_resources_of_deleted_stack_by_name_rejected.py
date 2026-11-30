"""cfn-s3-resources-of-deleted-stack-by-name-rejected."""

from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "cfn-s3-resources-of-deleted-stack-by-name-rejected"
GROUP = "negative-classes"
SERVICES = ["cloudformation", "s3"]


@tags("axis:rejection", "cap:c3", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """After a bucket stack is deleted, ListStackResources by NAME is refused with the exact
    ValidationError message, while the same call by StackId still returns the bucket row as
    DELETE_COMPLETE and the active-stack derivation excludes the stack entirely.
    """
    cfn = ctx.client("cloudformation")
    tok = ctx.unique_name("sim2real-cfns3-del-")
    stack = f"{tok}-s"
    stack_id = _launch(ctx, stack, _template({"Data": {"Type": "AWS::S3::Bucket"}}))
    assert _settle(cfn, stack) == "CREATE_COMPLETE", "the stack did not create"
    assert _breakdown(cfn, tok)["total"] == [stack], "the live bucket stack must count"

    cfn.delete_stack(StackName=stack)
    status = _settle(cfn, stack)
    assert status == "GONE", f"the stack name still resolves after delete: {status!r}"

    # Break exactly one thing: the deleted stack is addressed by its released NAME.
    code, message = _error(lambda: cfn.list_stack_resources(StackName=stack))
    assert code == "ValidationError", (
        f"ListStackResources on the deleted stack's name raised {code!r}, expected 'ValidationError'"
    )
    assert message == f"Stack with id {stack} does not exist", (
        f"ListStackResources on the deleted stack's name raised message {message!r}"
    )

    # Positive control: the StackId still answers, with the bucket's terminal row.
    rows = [(r["ResourceType"], r["ResourceStatus"]) for r in _resources(cfn, stack_id)]
    assert rows == [("AWS::S3::Bucket", "DELETE_COMPLETE")], (
        f"ListStackResources by StackId of the deleted stack returned {rows!r}"
    )
    deleted = [s["StackStatus"] for p in cfn.get_paginator("list_stacks").paginate()
               for s in p["StackSummaries"] if s["StackId"] == stack_id]
    assert deleted == ["DELETE_COMPLETE"], f"unfiltered ListStacks reports the stack as {deleted!r}"
    assert _active_stacks(cfn, tok) == [], "a deleted stack must not appear under the active filter"


#: The stack statuses the task counts as ACTIVE — exactly the two its derivation filters on.
_ACTIVE = ("CREATE_COMPLETE", "UPDATE_COMPLETE")

#: The S3 bucket variants the task breaks the answer down by, keyed on CloudFormation resource type.
_VARIANTS = {
    "AWS::S3::Bucket": "regular",
    "AWS::S3Vectors::VectorBucket": "vector",
    "AWS::S3Tables::TableBucket": "table",
}

#: The stack create/delete poll. Over 300, so the suite's re-validation ceiling is lifted to fit a
#: stack round trip that rolls back or tears down a bucket.
_STACK_DEADLINE_S = 600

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
    """(code, message) fn() raises; raises itself when the call SUCCEEDS, because real AWS
    rejects it and an emulator accepting it is the finding."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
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
    the StackId. A failed delete raises."""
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

def _resources(cfn, stack: str) -> list[dict]:
    """Every StackResourceSummary, PAGINATED (a page holds at most 100)."""
    rows: list[dict] = []
    for page in cfn.get_paginator("list_stack_resources").paginate(StackName=stack):
        rows.extend(page["StackResourceSummaries"])
    return rows

def _active_stacks(cfn, prefix: str) -> list[str]:
    """The task's first step, scoped to this check's own stacks: the account is shared, so every
    other stack in it is someone else's estate and not part of the answer."""
    names: list[str] = []
    for page in cfn.get_paginator("list_stacks").paginate(StackStatusFilter=list(_ACTIVE)):
        names.extend(s["StackName"] for s in page["StackSummaries"]
                     if s["StackName"].startswith(prefix))
    return sorted(names)

def _breakdown(cfn, prefix: str) -> dict:
    """The task's derivation: active stacks -> their resource types -> which bucket variants each
    declares. A stack counts ONCE in `total` however many buckets it declares."""
    out: dict = {"total": [], "regular": [], "vector": [], "table": []}
    for name in _active_stacks(cfn, prefix):
        kinds = {_VARIANTS[r["ResourceType"]] for r in _resources(cfn, name)
                 if r["ResourceType"] in _VARIANTS}
        if kinds:
            out["total"].append(name)
            for kind in sorted(kinds):
                out[kind].append(name)
    return out


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
