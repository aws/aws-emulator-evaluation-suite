"""cfn-glue-table-defaults-applied."""

from __future__ import annotations

import time
from pathlib import Path

from behavioral_harness import tags

CHECK = "cfn-glue-table-defaults-applied"
GROUP = "deploy-table-not-view"
SERVICES = ['athena', 'cloudformation', 'glue']

_HERE = Path(__file__).parent
TEMPLATE = _HERE / "deployments" / "glue-table-stack" / "template.json"

#: Stack teardown poll, in seconds.
_DESTROY_DEADLINE_S = 600


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """The CFN-created table comes back with the documented defaults for every field the template
    omitted: zero retention, uncompressed, empty serde and table parameters, a fresh VersionId, not
    registered with Lake Formation, owned by this catalog, and created by a principal of this account.
    """
    est = _deploy_estate(ctx)
    t = ctx.client("glue").get_table(DatabaseName=est["db"], Name=est["table"])["Table"]
    sd = t["StorageDescriptor"]

    got = {
        "Retention": t.get("Retention"),
        "Parameters": t.get("Parameters"),
        "VersionId": t.get("VersionId"),
        "IsRegisteredWithLakeFormation": t.get("IsRegisteredWithLakeFormation"),
        "IsMaterializedView": t.get("IsMaterializedView"),
        "CatalogId": t.get("CatalogId"),
        "sd.Compressed": sd.get("Compressed"),
        "sd.NumberOfBuckets": sd.get("NumberOfBuckets"),
        "sd.StoredAsSubDirectories": sd.get("StoredAsSubDirectories"),
        "sd.SortColumns": sd.get("SortColumns"),
        "sd.Parameters": sd.get("Parameters"),
        "sd.SerdeInfo": sd.get("SerdeInfo"),
    }
    want = {
        "Retention": 0,
        "Parameters": {},
        "VersionId": "0",
        "IsRegisteredWithLakeFormation": False,
        "IsMaterializedView": False,
        "CatalogId": ctx.account,
        "sd.Compressed": False,
        "sd.NumberOfBuckets": 0,
        "sd.StoredAsSubDirectories": False,
        "sd.SortColumns": [],
        "sd.Parameters": {},
        "sd.SerdeInfo": {
            "SerializationLibrary": "org.apache.hadoop.hive.serde2.lazy.LazySimpleSerDe",
            "Parameters": {},
        },
    }
    diff = {k: (got[k], want[k]) for k in want if got[k] != want[k]}
    assert diff == {}, f"defaults not applied (got, want): {diff!r}"
    created_by = t.get("CreatedBy") or ""
    assert created_by.startswith(f"arn:aws:iam::{ctx.account}:") or created_by.startswith(
        f"arn:aws:sts::{ctx.account}:"), f"CreatedBy is {created_by!r}, not a principal of this account"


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
    """Delete every object VERSION and delete marker; return what remains.

    The data bucket is versioned, so a plain delete_objects leaves
    versions behind and the bucket delete fails BucketNotEmpty. NoSuchBucket means nothing is left.
    """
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
    """Create the stack and wait for ANY terminal state. The delete (which first empties the
    stack's data bucket, the carved-away autoDeleteObjects) is registered BEFORE the create.

    Returns {"stack", "status", "outputs", "destroy"}; the caller asserts the status, so a
    deliberately failing template and a healthy one share one code path.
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
        if _delete() != 0:
            raise RuntimeError(f"stack {stack} did not reach DELETE_COMPLETE")

    ctx.on_cleanup(_delete_net)  # BEFORE the create: a check killed mid-apply otherwise strands it
    cfn.create_stack(
        StackName=stack,
        TemplateBody=template.read_text(),
        Parameters=[{"ParameterKey": k, "ParameterValue": v} for k, v in params.items()],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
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
