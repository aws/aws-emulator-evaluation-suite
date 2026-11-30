"""cfn-s3-updates-move-a-stack-into-and-out-of-the-bucket-count."""

from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "cfn-s3-updates-move-a-stack-into-and-out-of-the-bucket-count"
GROUP = "derivation"
SERVICES = ["cloudformation", "s3"]


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A stack updated to add a bucket joins the active-bucket-stack count as UPDATE_COMPLETE;
    updated again to drop the bucket, it leaves the count while staying UPDATE_COMPLETE, so only
    the current resource set decides.
    """
    cfn = ctx.client("cloudformation")
    s3 = ctx.client("s3")
    tok = ctx.unique_name("sim2real-cfns3-upd-")
    stack = f"{tok}-s"
    handle = {"Handle": {"Type": "AWS::CloudFormation::WaitConditionHandle"}}
    _launch(ctx, stack, _template(handle))
    assert _settle(cfn, stack) == "CREATE_COMPLETE", "the stack did not create"
    assert _breakdown(cfn, tok)["total"] == [], "a bucketless stack must not count"

    cfn.update_stack(StackName=stack, TemplateBody=_template(
        {**handle, "Data": {"Type": "AWS::S3::Bucket"}}))
    status = _settle(cfn, stack)
    assert status == "UPDATE_COMPLETE", f"the add-bucket update reached {status!r}"
    rows = {r["LogicalResourceId"]: (r["ResourceType"], r["ResourceStatus"])
            for r in _resources(cfn, stack)}
    assert rows.get("Data") == ("AWS::S3::Bucket", "CREATE_COMPLETE"), (
        f"after adding a bucket the stack lists {rows!r}"
    )
    bucket = next(r["PhysicalResourceId"] for r in _resources(cfn, stack)
                  if r["LogicalResourceId"] == "Data")
    s3.head_bucket(Bucket=bucket)
    got = _breakdown(cfn, tok)
    assert got["total"] == [stack] and got["regular"] == [stack], (
        f"an UPDATE_COMPLETE stack declaring a bucket must count; got {got!r}"
    )

    cfn.update_stack(StackName=stack, TemplateBody=_template(handle))
    status = _settle(cfn, stack)
    assert status == "UPDATE_COMPLETE", f"the drop-bucket update reached {status!r}"
    types = sorted(r["ResourceType"] for r in _resources(cfn, stack))
    assert types == ["AWS::CloudFormation::WaitConditionHandle"], (
        f"after dropping the bucket the stack still lists {types!r}"
    )
    active = _active_stacks(cfn, tok)
    assert active == [stack], f"the stack must still be active, ListStacks returned {active!r}"
    got = _breakdown(cfn, tok)
    assert got["total"] == [], f"the stack no longer declares a bucket but the derivation gave {got!r}"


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
    the StackId. The delete raises if the stack does not reach GONE."""
    cfn = cfn or ctx.client("cloudformation")

    def _delete_net() -> None:
        cfn.delete_stack(StackName=stack)
        status = _poll(lambda: _stack_status(cfn, stack),
                       lambda s: s in ("GONE", "DELETE_FAILED"),
                       timeout_s=float(_STACK_DEADLINE_S), interval_s=5.0,
                       description=f"stack {stack} deleted")
        assert status == "GONE", f"stack {stack} failed to delete, reached {status!r}"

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
