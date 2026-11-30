"""cfn-s3-active-stacks-counted-once-per-bucket-declaring-stack."""

from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "cfn-s3-active-stacks-counted-once-per-bucket-declaring-stack"
GROUP = "derivation"
SERVICES = ["cloudformation", "s3"]


@tags("axis:happy-path", "cap:c3", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Counting active stacks that declare an S3 bucket counts STACKS, not buckets: a two-bucket
    stack contributes one stack with two AWS::S3::Bucket rows, and a bucket-less stack contributes
    neither a stack nor a row.
    """
    cfn = ctx.client("cloudformation")
    s3 = ctx.client("s3")
    tok = ctx.unique_name("sim2real-cfns3-once-")
    stacks = {
        f"{tok}-one": _template({"Logs": {"Type": "AWS::S3::Bucket"}}),
        f"{tok}-two": _template({"Raw": {"Type": "AWS::S3::Bucket"},
                                 "Curated": {"Type": "AWS::S3::Bucket"}}),
        f"{tok}-none": _template({"Handle": {"Type": "AWS::CloudFormation::WaitConditionHandle"}}),
    }
    for name, body in stacks.items():
        _launch(ctx, name, body)
    for name in stacks:
        status = _settle(cfn, name)
        assert status == "CREATE_COMPLETE", f"stack {name} reached {status!r}, not CREATE_COMPLETE"

    active = _active_stacks(cfn, tok)
    assert active == sorted(stacks), (
        f"ListStacks(CREATE_COMPLETE, UPDATE_COMPLETE) under {tok!r} returned {active!r}, "
        f"expected all three {sorted(stacks)!r}"
    )

    bucket_rows = {name: sorted(r["LogicalResourceId"] for r in _resources(cfn, name)
                                if r["ResourceType"] == "AWS::S3::Bucket") for name in stacks}
    assert bucket_rows == {f"{tok}-one": ["Logs"], f"{tok}-two": ["Curated", "Raw"],
                           f"{tok}-none": []}, (
        f"ListStackResources reported these AWS::S3::Bucket rows per stack: {bucket_rows!r}"
    )

    got = _breakdown(cfn, tok)
    assert got["total"] == [f"{tok}-one", f"{tok}-two"], (
        f"the derivation counted {got['total']!r}; the two-bucket stack must count once and the "
        f"bucketless stack not at all"
    )
    assert got["regular"] == got["total"] and got["vector"] == [] and got["table"] == [], (
        f"only regular buckets were declared, but the breakdown is {got!r}"
    )

    # The rows name real buckets: each physical id resolves in S3 itself.
    for name in got["total"]:
        for row in _resources(cfn, name):
            if row["ResourceType"] == "AWS::S3::Bucket":
                loc = s3.get_bucket_location(Bucket=row["PhysicalResourceId"])
                # us-east-1 is S3's documented null LocationConstraint, not a pinned region.
                region = loc.get("LocationConstraint") or "us-east-1"
                assert region == ctx.region, (
                    f"{row['PhysicalResourceId']!r} from stack {name} is in {region!r}, "
                    f"expected {ctx.region!r}"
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
