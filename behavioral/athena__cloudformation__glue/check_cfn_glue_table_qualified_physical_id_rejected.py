"""cfn-glue-table-qualified-physical-id-rejected."""

from __future__ import annotations

import time
from pathlib import Path

from behavioral_harness import tags

CHECK = "cfn-glue-table-qualified-physical-id-rejected"
GROUP = "deploy-resource-provenance"
SERVICES = ['athena', 'cloudformation', 'glue']

_HERE = Path(__file__).parent
TEMPLATE = _HERE / "deployments" / "glue-table-stack" / "template.json"

#: Stack teardown poll, in seconds.
_DESTROY_DEADLINE_S = 600


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """The `database|table` spelling of a CFN-created Glue table is NOT its physical id:
    DescribeStackResources refuses it with ValidationError and the service's own message, while
    the bare name still resolves the same stack.
    """
    est = _deploy_estate(ctx)
    cfn = ctx.client("cloudformation")

    # Positive control: the bare name resolves the stack.
    rows = cfn.describe_stack_resources(PhysicalResourceId=est["table"])["StackResources"]
    owners = sorted({r["StackName"] for r in rows})
    assert owners == [est["stack"]], f"the bare physical id resolved {owners!r}"

    qualified = f"{est['db']}|{est['table']}"
    error = _error_response(lambda: cfn.describe_stack_resources(PhysicalResourceId=qualified))
    expected_message = f"Stack for {qualified} does not exist"
    assert (error["Code"], error["Message"]) == ("ValidationError", expected_message), (
        f"DescribeStackResources(PhysicalResourceId={qualified!r}) returned "
        f"({error['Code']!r}, {error['Message']!r}); expected (\"ValidationError\", "
        f"{expected_message!r})"
    )
    # The refusal changed nothing: the bare lookup still answers.
    again = cfn.describe_stack_resources(PhysicalResourceId=est["table"])["StackResources"]
    assert len(again) == 3, f"after the refused lookup the stack lists {len(again)} resources"


# ===== helpers =====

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


def _error_response(fn) -> dict:
    """The AWS error fn() raises. Raises when the call SUCCEEDS: an emulator accepting what real
    AWS rejects is the strongest signal there is, and a falsy sentinel would hide it."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


def _empty_bucket(ctx, bucket: str) -> None:
    """Delete every object VERSION and delete marker, so the bucket's own delete does not fail
    BucketNotEmpty. NoSuchBucket means nothing is left; any other failure raises."""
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
        """Idempotent-once by STATE, so the net below is still a real destroy. A delete that does
        not reach DELETE_COMPLETE raises, instead of leaving a leak unreported."""
        if state["deleted"] is not None:
            return state["deleted"]
        if state["bucket"]:
            _empty_bucket(ctx, state["bucket"])
        cfn.delete_stack(StackName=stack)
        _poll(lambda: _stack_status(ctx, stack), lambda s: s in ("GONE", "DELETE_FAILED"),
              timeout_s=float(_DESTROY_DEADLINE_S), interval_s=5.0,
              description=f"stack {stack} deleted")
        status = _stack_status(ctx, stack)
        state["deleted"] = 0 if status == "GONE" else 1
        if status != "GONE":
            raise AssertionError(f"stack {stack} ended delete at {status}, not DELETE_COMPLETE")
        return state["deleted"]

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
