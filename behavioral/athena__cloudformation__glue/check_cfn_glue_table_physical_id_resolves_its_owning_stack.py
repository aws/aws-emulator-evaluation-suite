"""cfn-glue-table-physical-id-resolves-its-owning-stack."""

from __future__ import annotations

import time
from pathlib import Path

from behavioral_harness import tags

CHECK = "cfn-glue-table-physical-id-resolves-its-owning-stack"
GROUP = "deploy-resource-provenance"
SERVICES = ['athena', 'cloudformation', 'glue']

_HERE = Path(__file__).parent
TEMPLATE = _HERE / "deployments" / "glue-table-stack" / "template.json"

#: Stack teardown poll, in seconds.
_DESTROY_DEADLINE_S = 600


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A Glue table's bare name, used as a PhysicalResourceId, keeps resolving its owning stack and
    the stack's whole resource set across an in-place update that touches only the table: the
    physical id does not move, and an unrelated resource's own status is untouched by it.
    """
    est = _deploy_estate(ctx)
    cfn = ctx.client("cloudformation")

    before = _resolve(cfn, est["table"])
    assert before["by_logical"] == {
        "AthenaDataBucket": ("AWS::S3::Bucket", est["bucket"]),
        "GlueDatabase": ("AWS::Glue::Database", est["db"]),
        "AthenaTable": ("AWS::Glue::Table", est["table"]),
    }, f"the stack's resources resolved as {before['by_logical']!r}"
    assert before["statuses"] == {k: "CREATE_COMPLETE" for k in before["by_logical"]}, (
        f"freshly-created resources report {before['statuses']!r}"
    )

    # An update that changes ONLY the table (TableType unset -> EXTERNAL_TABLE), through the same
    # physical id: Glue's UpdateTable, not a replacement.
    cfn.update_stack(
        StackName=est["stack"],
        TemplateBody=TEMPLATE.read_text(),
        Parameters=[
            {"ParameterKey": "DatabaseName", "ParameterValue": est["db"]},
            {"ParameterKey": "TableName", "ParameterValue": est["table"]},
            {"ParameterKey": "TableType", "ParameterValue": "EXTERNAL_TABLE"},
        ],
    )
    update_status = _poll(
        lambda: _stack_status(ctx, est["stack"]),
        lambda s: s in ("UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE", "UPDATE_FAILED",
                        "UPDATE_ROLLBACK_FAILED"),
        timeout_s=300.0, interval_s=3.0,
        description=f"stack {est['stack']} update reached a terminal state",
    )
    assert update_status == "UPDATE_COMPLETE", (
        f"the TableType-only update reached {update_status!r}, not UPDATE_COMPLETE"
    )
    t = ctx.client("glue").get_table(DatabaseName=est["db"], Name=est["table"])["Table"]
    assert t.get("TableType") == "EXTERNAL_TABLE", (
        f"the update did not apply: TableType is {t.get('TableType')!r}"
    )

    after = _resolve(cfn, est["table"])
    assert after["by_logical"] == before["by_logical"], (
        f"an update that only changed TableType moved a physical id: {before['by_logical']!r} -> "
        f"{after['by_logical']!r}"
    )
    assert after["statuses"]["AthenaTable"] == "UPDATE_COMPLETE", (
        f"the table that the update changed reports {after['statuses']['AthenaTable']!r}"
    )
    assert after["statuses"]["AthenaDataBucket"] == before["statuses"]["AthenaDataBucket"], (
        f"the bucket, no part of the update, moved from {before['statuses']['AthenaDataBucket']!r} "
        f"to {after['statuses']['AthenaDataBucket']!r}"
    )
    assert after["statuses"]["GlueDatabase"] == before["statuses"]["GlueDatabase"], (
        f"the database, no part of the update, moved from {before['statuses']['GlueDatabase']!r} "
        f"to {after['statuses']['GlueDatabase']!r}"
    )

    # The database's physical id independently resolves the same, now-updated stack.
    db_rows = cfn.describe_stack_resources(PhysicalResourceId=est["db"])["StackResources"]
    db_by_logical = {r["LogicalResourceId"]: r["ResourceStatus"] for r in db_rows}
    assert db_by_logical == after["statuses"], (
        f"the database's physical id resolved statuses {db_by_logical!r}, the table's resolved "
        f"{after['statuses']!r}"
    )


def _resolve(cfn, physical_id: str) -> dict:
    """DescribeStackResources by `physical_id`, projected to per-logical-id (type, physical id) and
    (logical id -> status)."""
    rows = cfn.describe_stack_resources(PhysicalResourceId=physical_id)["StackResources"]
    return {
        "by_logical": {r["LogicalResourceId"]: (r["ResourceType"], r["PhysicalResourceId"]) for r in rows},
        "statuses": {r["LogicalResourceId"]: r["ResourceStatus"] for r in rows},
    }


# ===== self-contained helpers =====

def _poll(probe, predicate, *, timeout_s=120.0, interval_s=2.0, description="condition"):
    """Poll probe() until predicate(result) is truthy; return the final result (raises on timeout)."""
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _empty_bucket(ctx, bucket: str) -> int:
    """Delete every object version and delete marker; return what remains (a failure raises).
    The bucket is versioned, so a plain delete_objects leaves versions and DeleteBucket fails
    BucketNotEmpty. NoSuchBucket means nothing is left."""
    from botocore.exceptions import ClientError

    s3 = ctx.client("s3")
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if objs:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": objs})
        left = 0
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            left += len(page.get("Versions") or []) + len(page.get("DeleteMarkers") or [])
        return left
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchBucket":
            return 0
        raise


def _stack_status(ctx, stack: str) -> str:
    from botocore.exceptions import ClientError

    try:
        stacks = ctx.client("cloudformation").describe_stacks(StackName=stack)["Stacks"]
    except ClientError as exc:
        if "does not exist" in str(exc):
            return "GONE"
        raise
    return stacks[0]["StackStatus"]


def _deploy_stack(ctx, template: Path, params: dict) -> dict:
    """Create the stack and wait for any terminal state; return {"stack", "status", "outputs",
    "destroy"}. The delete, which first empties the stack's data bucket (standing in for an
    autoDeleteObjects custom resource), is registered before the create; the caller asserts the
    status, so a deliberately failing template and a healthy one share one code path.
    """
    ctx.verify_account_safety()
    cfn = ctx.client("cloudformation")
    stack = ctx.unique_name("sim2real-athorigin-")
    state = {"deleted": None, "bucket": None}

    def _delete() -> int:
        """Idempotent-once by STATE, so the net below is still a real destroy."""
        if state["deleted"] is not None:
            return state["deleted"]
        if state["bucket"]:
            _empty_bucket(ctx, state["bucket"])
        cfn.delete_stack(StackName=stack)
        try:
            _poll(lambda: _stack_status(ctx, stack), lambda s: s in ("GONE", "DELETE_FAILED"),
                  timeout_s=float(_DESTROY_DEADLINE_S), interval_s=5.0,
                  description=f"stack {stack} deleted")
        except AssertionError:
            state["deleted"] = 1
            return 1
        state["deleted"] = 0 if _stack_status(ctx, stack) == "GONE" else 1
        return state["deleted"]

    def _delete_net() -> None:
        rc = _delete()
        if rc != 0:
            raise AssertionError(f"stack {stack} did not reach DELETE_COMPLETE")

    ctx.on_cleanup(_delete_net)  # BEFORE the create: a check killed mid-apply otherwise strands it
    cfn.create_stack(
        StackName=stack,
        TemplateBody=template.read_text(),
        Parameters=[{"ParameterKey": k, "ParameterValue": v} for k, v in params.items()],
    )
    status = _poll(
        lambda: _stack_status(ctx, stack),
        lambda s: s in ("CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
                        "GONE"),
        timeout_s=300.0, interval_s=3.0, description=f"stack {stack} reached a terminal state")
    outs: dict = {}
    if status == "CREATE_COMPLETE":
        outs = {o["OutputKey"]: o["OutputValue"]
                for o in cfn.describe_stacks(StackName=stack)["Stacks"][0].get("Outputs", [])}
        state["bucket"] = outs.get("BucketName")
    return {"stack": stack, "status": status, "outputs": outs, "destroy": _delete}



def _deploy_estate(ctx, *, table_type: str = "") -> dict:
    """The stack (bucket + database + table) under fresh names; asserts it built."""
    tok = ctx.unique_name("sim2real-athorigin-")
    db, table = f"{tok}-db", f"{tok}-tbl"
    params = {"DatabaseName": db, "TableName": table}
    if table_type:
        params["TableType"] = table_type
    est = _deploy_stack(ctx, TEMPLATE, params)
    assert est["status"] == "CREATE_COMPLETE", (
        f"stack {est['stack']} reached {est['status']!r}, not CREATE_COMPLETE - read its stack "
        f"events for the resource that failed"
    )
    est.update(db=db, table=table, bucket=est["outputs"].get("BucketName", ""))
    assert est["bucket"], f"the stack produced no BucketName output: {est['outputs']!r}"
    return est


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
