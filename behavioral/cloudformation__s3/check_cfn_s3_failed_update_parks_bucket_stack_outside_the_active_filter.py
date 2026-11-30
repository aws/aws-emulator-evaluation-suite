"""cfn-s3-failed-update-parks-bucket-stack-outside-the-active-filter."""

from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "cfn-s3-failed-update-parks-bucket-stack-outside-the-active-filter"
GROUP = "derivation"
SERVICES = ["cloudformation", "s3"]


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A failed update rolls a bucket stack back to UPDATE_ROLLBACK_COMPLETE: its original bucket is
    restored and still live, yet the stack falls outside the CREATE/UPDATE_COMPLETE active filter.
    """
    cfn = ctx.client("cloudformation")
    s3 = ctx.client("s3")
    tok = ctx.unique_name("sim2real-cfns3-urb-")
    stack = f"{tok}-s"
    base = {"Data": {"Type": "AWS::S3::Bucket"}}
    _launch(ctx, stack, _template(base))
    assert _settle(cfn, stack) == "CREATE_COMPLETE", "the stack did not create"
    before = {r["LogicalResourceId"]: r["PhysicalResourceId"] for r in _resources(cfn, stack)}

    cfn.update_stack(StackName=stack, TemplateBody=_template(
        {**base, "Extra": {"Type": "AWS::S3::Bucket",
                           "Properties": {"BucketName": "Upper_Case_Name"}}}))
    status = _settle(cfn, stack)
    assert status == "UPDATE_ROLLBACK_COMPLETE", (
        f"an update adding an invalid bucket reached {status!r}, expected UPDATE_ROLLBACK_COMPLETE"
    )
    after = {r["LogicalResourceId"]: (r["PhysicalResourceId"], r["ResourceStatus"])
             for r in _resources(cfn, stack)}
    assert after == {"Data": (before["Data"], "CREATE_COMPLETE")}, (
        f"after the rollback the stack lists {after!r}; expected only the original bucket "
        f"{before['Data']!r}"
    )
    s3.head_bucket(Bucket=before["Data"])  # the kept bucket is live

    parked = sorted(s["StackName"] for p in cfn.get_paginator("list_stacks").paginate(
        StackStatusFilter=["UPDATE_ROLLBACK_COMPLETE"]) for s in p["StackSummaries"]
        if s["StackName"].startswith(tok))
    assert parked == [stack], f"ListStacks(UPDATE_ROLLBACK_COMPLETE) under {tok!r} gave {parked!r}"
    got = _breakdown(cfn, tok)
    assert got["total"] == [], (
        f"an UPDATE_ROLLBACK_COMPLETE stack is outside the task's active filter; got {got!r}"
    )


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
        from botocore.exceptions import ClientError

        try:
            cfn.delete_stack(StackName=stack)
            status = _poll(lambda: _stack_status(cfn, stack),
                           lambda s: s in ("GONE", "DELETE_FAILED"),
                           timeout_s=float(_STACK_DEADLINE_S), interval_s=5.0,
                           description=f"stack {stack} deleted")
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code", "")
            if any(t in code for t in ("NotFound", "NoSuch", "NonExistent", "DoesNotExist")):
                return
            raise
        if status != "GONE":
            raise RuntimeError(f"stack {stack} reached {status}")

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
