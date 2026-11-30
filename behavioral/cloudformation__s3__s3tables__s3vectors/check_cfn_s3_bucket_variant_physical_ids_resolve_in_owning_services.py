"""cfn-s3-bucket-variant-physical-ids-resolve-in-owning-services."""

from __future__ import annotations

import json
import sys
import time

from behavioral_harness import tags

CHECK = "cfn-s3-bucket-variant-physical-ids-resolve-in-owning-services"
GROUP = "derivation"
SERVICES = ["cloudformation", "s3", "s3tables", "s3vectors"]


@tags("axis:happy-path", "cap:c3", "concern:deploy", "plane:control")
def run(ctx) -> None:
    """Each bucket variant's resource row names a bucket its own service resolves: a regular bucket
    by NAME in S3, a vector bucket by ARN in S3 Vectors, a table bucket by ARN in S3 Tables — and
    each Ref output equals the row's physical id.
    """
    cfn = ctx.client("cloudformation")
    tok = ctx.unique_name("sim2real-cfns3-ids-")
    stack = f"{tok}-s"
    vname, tname = f"{tok}-v", f"{tok}-t"
    _launch(ctx, stack, _template(
        {"Plain": {"Type": "AWS::S3::Bucket"},
         "Vectors": {"Type": "AWS::S3Vectors::VectorBucket",
                     "Properties": {"VectorBucketName": vname}},
         "Tables": {"Type": "AWS::S3Tables::TableBucket",
                    "Properties": {"TableBucketName": tname}}},
        {k: {"Value": {"Ref": k}} for k in ("Plain", "Vectors", "Tables")}))
    assert _settle(cfn, stack) == "CREATE_COMPLETE", "the stack did not create"

    rows = {r["LogicalResourceId"]: r["PhysicalResourceId"] for r in _resources(cfn, stack)}
    outs = {o["OutputKey"]: o["OutputValue"]
            for o in cfn.describe_stacks(StackName=stack)["Stacks"][0].get("Outputs", [])}
    assert outs == rows, f"Ref outputs {outs!r} differ from the resource rows {rows!r}"

    loc = ctx.client("s3").get_bucket_location(Bucket=rows["Plain"])
    # us-east-1 is S3's documented null LocationConstraint, not a pinned region.
    region = loc.get("LocationConstraint") or "us-east-1"
    assert region == ctx.region, f"the regular bucket {rows['Plain']!r} is in {region!r}"

    vb = ctx.client("s3vectors").get_vector_bucket(vectorBucketArn=rows["Vectors"])["vectorBucket"]
    assert (vb["vectorBucketName"], vb["vectorBucketArn"]) == (vname, rows["Vectors"]), (
        f"S3 Vectors resolves the row {rows['Vectors']!r} to {vb!r}, expected name {vname!r}"
    )
    tb = ctx.client("s3tables").get_table_bucket(tableBucketARN=rows["Tables"])
    assert (tb["name"], tb["arn"]) == (tname, rows["Tables"]), (
        f"S3 Tables resolves the row {rows['Tables']!r} to name={tb.get('name')!r} "
        f"arn={tb.get('arn')!r}, expected {tname!r}"
    )
    assert rows["Vectors"].endswith(f":bucket/{vname}") and rows["Tables"].endswith(
        f":bucket/{tname}"), f"the ARN rows do not end in their bucket names: {rows!r}"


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
    the StackId. The net raises when the delete does not complete."""
    cfn = cfn or ctx.client("cloudformation")

    def _delete_net() -> None:
        try:
            cfn.delete_stack(StackName=stack)
            status = _poll(lambda: _stack_status(cfn, stack),
                           lambda s: s in ("GONE", "DELETE_FAILED"),
                           timeout_s=float(_STACK_DEADLINE_S), interval_s=5.0,
                           description=f"stack {stack} deleted")
        except Exception as exc:  # noqa: BLE001 - a teardown must not mask the verdict
            teardown_code = (getattr(exc, "response", None) or {}).get("Error", {}).get("Code", "")
            if (
                not any(t in teardown_code for t in ("NotFound", "NoSuch", "NonExistent", "DoesNotExist"))
            ):
                raise RuntimeError(
                    f"stack {stack} delete raised {type(exc).__name__}: {exc}"
                ) from exc
            return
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


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
