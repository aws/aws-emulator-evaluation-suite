"""cfn-s3-rolled-back-bucket-stack-left-out-of-the-active-count."""

from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "cfn-s3-rolled-back-bucket-stack-left-out-of-the-active-count"
GROUP = "derivation"
SERVICES = ["cloudformation", "s3"]


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A stack whose bucket failed to create rolls back, still lists its AWS::S3::Bucket row as
    DELETE_COMPLETE, and is excluded from an active-stacks-with-buckets count only by its
    ROLLBACK_COMPLETE status; a healthy sibling stack counts.
    """
    cfn = ctx.client("cloudformation")
    tok = ctx.unique_name("sim2real-cfns3-rb-")
    good, dead = f"{tok}-good", f"{tok}-dead"
    _launch(ctx, good, _template({"Data": {"Type": "AWS::S3::Bucket"}}))
    _launch(ctx, dead, _template({"Data": {"Type": "AWS::S3::Bucket",
                                           "Properties": {"BucketName": "Upper_Case_Name"}}}))

    assert _settle(cfn, good) == "CREATE_COMPLETE", "the control stack did not create"
    status = _settle(cfn, dead)
    assert status == "ROLLBACK_COMPLETE", (
        f"a stack whose only bucket has an invalid name reached {status!r}, expected "
        f"ROLLBACK_COMPLETE"
    )

    failed = [e["ResourceStatus"] for e in cfn.describe_stack_events(StackName=dead)["StackEvents"]
              if e["LogicalResourceId"] == "Data"]
    assert "CREATE_FAILED" in failed, (
        f"the bucket's events are {failed!r}; the rollback must be caused by its CREATE_FAILED"
    )

    rows = [(r["ResourceType"], r["ResourceStatus"]) for r in _resources(cfn, dead)]
    assert rows == [("AWS::S3::Bucket", "DELETE_COMPLETE")], (
        f"the rolled-back stack lists {rows!r}; it should keep its one bucket row as DELETE_COMPLETE"
    )

    # The positive control for the exclusion: the same stack IS listed under its own status.
    rolled = sorted(s["StackName"] for p in cfn.get_paginator("list_stacks").paginate(
        StackStatusFilter=["ROLLBACK_COMPLETE"]) for s in p["StackSummaries"]
        if s["StackName"].startswith(tok))
    assert rolled == [dead], f"ListStacks(ROLLBACK_COMPLETE) under {tok!r} returned {rolled!r}"

    got = _breakdown(cfn, tok)
    assert got["total"] == [good], (
        f"the active-stack derivation counted {got['total']!r}; only the healthy stack {good!r} "
        f"may count"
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
