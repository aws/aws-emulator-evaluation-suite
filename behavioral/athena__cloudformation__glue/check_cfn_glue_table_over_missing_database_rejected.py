"""cfn-glue-table-over-missing-database-rejected."""

from __future__ import annotations

import time
from pathlib import Path

from behavioral_harness import tags

CHECK = "cfn-glue-table-over-missing-database-rejected"
GROUP = "deploy-resource-provenance"
SERVICES = ['athena', 'cloudformation', 'glue']

_HERE = Path(__file__).parent
TABLE_ONLY = _HERE / "deployments" / "glue-table-only" / "template.json"

#: Stack teardown poll, in seconds.
_DESTROY_DEADLINE_S = 600


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A stack whose only resource is a Glue table in a database that does not exist rolls
    back to ROLLBACK_COMPLETE with the table CREATE_FAILED and no catalog entry; the reference
    passes template validation and is refused only by the Glue handler.
    """
    glue = ctx.client("glue")
    cfn = ctx.client("cloudformation")

    # Positive control: an existing database accepts the table.
    db = _make_database(ctx)
    good_table = ctx.unique_name("sim2real-athorigin-tbl-")
    good = _deploy_stack(ctx, TABLE_ONLY, {"DatabaseName": db, "TableName": good_table})
    assert good["status"] == "CREATE_COMPLETE", f"the control stack reached {good['status']!r}"
    assert good["outputs"].get("TableName") == good_table, f"control outputs {good['outputs']!r}"
    got = glue.get_table(DatabaseName=db, Name=good_table)["Table"]["Name"]
    assert got == good_table, f"the control stack's table resolves as {got!r}"

    missing_db = ctx.unique_name("sim2real-athorigin-nodb-")
    bad_table = ctx.unique_name("sim2real-athorigin-tbl-")
    bad = _deploy_stack(ctx, TABLE_ONLY, {"DatabaseName": missing_db, "TableName": bad_table})
    assert bad["status"] == "ROLLBACK_COMPLETE", (
        f"a table over a missing database reached {bad['status']!r}, expected ROLLBACK_COMPLETE"
    )
    events = cfn.describe_stack_events(StackName=bad["stack"])["StackEvents"]
    failed = sorted({e["LogicalResourceId"] for e in events if e["ResourceStatus"] == "CREATE_FAILED"})
    assert failed == ["AthenaTable"], f"resources that CREATE_FAILED: {failed!r}"
    got = _error_code(lambda: glue.get_table(DatabaseName=missing_db, Name=bad_table))
    assert got == ("EntityNotFoundException", "Entity Not Found"), (
        f"the rolled-back table lookup returned {got!r}, expected a missing-database "
        "EntityNotFoundException"
    )


# ===== self-contained plumbing =====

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


def _error_code(fn) -> tuple:
    """The AWS (code, message) fn() raises. Raises when the call SUCCEEDS: an emulator accepting
    what real AWS rejects is the strongest signal there is, and a falsy sentinel would hide it as
    a plain code mismatch."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


def _empty_bucket(ctx, bucket: str) -> None:
    """Delete every object VERSION and delete marker so the bucket's own delete can proceed.

    The data bucket is versioned, so a plain delete_objects leaves versions behind and the
    bucket delete fails BucketNotEmpty. NoSuchBucket means nothing is left.
    """
    from botocore.exceptions import ClientError

    s3 = ctx.client("s3")
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if objs:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": objs})
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _make_database(ctx) -> str:
    """A Glue database; DeleteDatabase cascades to every table and view inside it."""
    glue = ctx.client("glue")
    db = ctx.unique_name("sim2real-athorigin-db-")
    glue.create_database(DatabaseInput={"Name": db}, Tags={"sim2real": CHECK})

    def _drop() -> None:
        from botocore.exceptions import ClientError

        try:
            glue.delete_database(Name=db)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "EntityNotFoundException":
                raise

    ctx.on_cleanup(_drop)
    return db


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
    stack's data bucket) is registered BEFORE the create.

    Returns {"stack", "status", "outputs", "destroy"}; the caller asserts the status, so a
    deliberately failing template and a healthy one share one code path.
    """
    ctx.verify_account_safety()
    cfn = ctx.client("cloudformation")
    stack = ctx.unique_name("sim2real-athorigin-")
    state = {"deleted": None, "bucket": None}

    def _delete() -> None:
        """Idempotent by STATE; a failed delete raises so cleanup failure is never silent."""
        if state["deleted"]:
            return
        if state["bucket"]:
            _empty_bucket(ctx, state["bucket"])
        cfn.delete_stack(StackName=stack)
        _poll(lambda: _stack_status(ctx, stack), lambda s: s in ("GONE", "DELETE_FAILED"),
              timeout_s=float(_DESTROY_DEADLINE_S), interval_s=5.0,
              description=f"stack {stack} deleted")
        status = _stack_status(ctx, stack)
        state["deleted"] = True
        if status != "GONE":
            raise AssertionError(f"stack {stack} ended delete at {status!r}, not GONE")

    ctx.on_cleanup(_delete)  # BEFORE the create: a check killed mid-apply otherwise strands it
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



if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
