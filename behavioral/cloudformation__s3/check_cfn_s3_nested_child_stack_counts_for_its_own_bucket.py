"""cfn-s3-nested-child-stack-counts-for-its-own-bucket."""

from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "cfn-s3-nested-child-stack-counts-for-its-own-bucket"
GROUP = "derivation"
SERVICES = ["cloudformation", "s3"]


@tags("axis:happy-path", "cap:c3", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A bucket declared in a NESTED stack makes the child count, not the parent: the child is its
    own active stack in ListStacks, carrying ParentId/RootId, and the parent lists only an
    AWS::CloudFormation::Stack row.
    """
    cfn = ctx.client("cloudformation")
    s3 = ctx.client("s3")
    tok = ctx.unique_name("sim2real-cfns3-nest-")

    # The child template has to live in S3: a plain bucket outside any stack, emptied then deleted.
    host = f"{tok}-tpl"
    kwargs = {"Bucket": host}
    # us-east-1 is the one region CreateBucket refuses a LocationConstraint for; not a pin.
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(lambda: _drop_bucket(ctx, host))
    s3.put_object(Bucket=host, Key="child.json",
                  Body=_template({"Inner": {"Type": "AWS::S3::Bucket"}}).encode())
    url = ctx.s3_object_url(f"https://s3.{ctx.region}.amazonaws.com/{host}/child.json", host, "child.json")

    parent = f"{tok}-parent"
    parent_id = _launch(ctx, parent, _template(
        {"Child": {"Type": "AWS::CloudFormation::Stack", "Properties": {"TemplateURL": url}}}))
    status = _settle(cfn, parent)
    assert status == "CREATE_COMPLETE", f"the parent stack reached {status!r}"

    parent_rows = [(r["LogicalResourceId"], r["ResourceType"]) for r in _resources(cfn, parent)]
    assert parent_rows == [("Child", "AWS::CloudFormation::Stack")], (
        f"the parent lists {parent_rows!r}; it should hold exactly the nested-stack row"
    )
    child_id = _resources(cfn, parent)[0]["PhysicalResourceId"]

    summaries = [s for p in cfn.get_paginator("list_stacks").paginate(
        StackStatusFilter=list(_ACTIVE)) for s in p["StackSummaries"]
        if s["StackName"].startswith(tok)]
    assert len(summaries) == 2, (
        f"ListStacks should list parent and child, got {[s['StackName'] for s in summaries]!r}"
    )
    child = next((s for s in summaries if s["StackId"] == child_id), None)
    assert child is not None, (
        f"the nested stack {child_id!r} is not among the active stacks "
        f"{[s['StackId'] for s in summaries]!r}"
    )
    assert child.get("ParentId") == parent_id and child.get("RootId") == parent_id, (
        f"the child summary carries ParentId={child.get('ParentId')!r} "
        f"RootId={child.get('RootId')!r}, expected both {parent_id!r}"
    )

    got = _breakdown(cfn, tok)
    assert got["total"] == [child["StackName"]], (
        f"only the child declares a bucket; the derivation counted {got['total']!r}"
    )
    inner = [r["PhysicalResourceId"] for r in _resources(cfn, child["StackName"])
             if r["ResourceType"] == "AWS::S3::Bucket"]
    assert len(inner) == 1, f"the child lists bucket rows {inner!r}, expected one"
    s3.head_bucket(Bucket=inner[0])


def _drop_bucket(ctx, bucket: str) -> None:
    from botocore.exceptions import ClientError

    s3 = ctx.client("s3")
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if objs:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": objs})
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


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
