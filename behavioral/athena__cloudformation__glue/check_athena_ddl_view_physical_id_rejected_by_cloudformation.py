"""athena-ddl-view-physical-id-rejected-by-cloudformation."""

from __future__ import annotations

import time
from pathlib import Path

from behavioral_harness import tags

CHECK = "athena-ddl-view-physical-id-rejected-by-cloudformation"
GROUP = "deploy-resource-provenance"
SERVICES = ['athena', 'cloudformation', 'glue']

_HERE = Path(__file__).parent
TEMPLATE = _HERE / "deployments" / "glue-table-stack" / "template.json"

#: Stack teardown poll, in seconds.
_DESTROY_DEADLINE_S = 600


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes", "concern:e2e", "dp:api", "plane:data")
def run(ctx) -> None:
    """A view created by Athena DDL inside a CloudFormation-owned database has NO owning stack:
    DescribeStackResources refuses its name with ValidationError, while the CFN-created table in the
    same database resolves.
    """
    est = _deploy_estate(ctx)
    cfn = ctx.client("cloudformation")
    glue = ctx.client("glue")
    wg = _make_workgroup(ctx, est["bucket"])

    view = "v_recent"
    ex, _ = _athena(ctx, wg, f'CREATE VIEW "{est["db"]}"."{view}" AS SELECT id, name FROM '
                             f'"{est["db"]}"."{est["table"]}" WHERE id > 1')
    assert ex["Status"]["State"] == "SUCCEEDED", f"CREATE VIEW ended {ex['Status']!r}"
    # Proof the machinery ran: the view IS in the catalog, as a view.
    vt = glue.get_table(DatabaseName=est["db"], Name=view)["Table"]
    assert vt.get("TableType") == "VIRTUAL_VIEW", f"the view's catalog entry is {vt.get('TableType')!r}"

    # Control: the CFN table resolves its stack.
    owners = sorted({r["StackName"] for r in
                     cfn.describe_stack_resources(PhysicalResourceId=est["table"])["StackResources"]})
    assert owners == [est["stack"]], f"the CFN table resolved {owners!r}"

    got = _error(lambda: cfn.describe_stack_resources(PhysicalResourceId=view))
    assert got == ("ValidationError", f"Stack for {view} does not exist"), (
        f"the Athena-created view {view!r} resolved through CloudFormation (got {got!r}); it has "
        f"no owning stack, so the lookup must be ValidationError with that message"
    )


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


def _error(fn) -> tuple[str, str]:
    """(code, message) fn() raises. Raises when the call SUCCEEDS: an emulator accepting what
    real AWS rejects is the strongest signal there is, and a falsy sentinel would hide it."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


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


def _make_workgroup(ctx, bucket: str) -> str:
    """An Athena workgroup whose ENFORCED result location is under the given bucket, so no query
    depends on the account's primary workgroup configuration."""
    ath = ctx.client("athena")
    wg = ctx.unique_name("sim2real-athorigin-wg-")
    ath.create_work_group(
        Name=wg,
        Configuration={
            "ResultConfiguration": {"OutputLocation": f"s3://{bucket}/athena-results/"},
            "EnforceWorkGroupConfiguration": True,
        },
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )

    def _drop() -> None:
        ath.delete_work_group(WorkGroup=wg, RecursiveDeleteOption=True)

    ctx.on_cleanup(_drop)
    return wg


def _athena(ctx, wg: str, sql: str, *, timeout_s: float = 180.0):
    """Run one statement to a TERMINAL state; return (execution, rows). Rows only on SUCCEEDED,
    paginated, each a list of VarCharValue (None for SQL NULL)."""
    ath = ctx.client("athena")
    qid = ath.start_query_execution(QueryString=sql, WorkGroup=wg)["QueryExecutionId"]
    ex = _poll(
        lambda: ath.get_query_execution(QueryExecutionId=qid)["QueryExecution"],
        lambda e: e["Status"]["State"] in ("SUCCEEDED", "FAILED", "CANCELLED"),
        timeout_s=timeout_s, interval_s=1.0, description=f"query {qid} reached a terminal state",
    )
    rows: list[list] = []
    if ex["Status"]["State"] == "SUCCEEDED":
        for page in ath.get_paginator("get_query_results").paginate(QueryExecutionId=qid):
            rows.extend([d.get("VarCharValue") for d in r["Data"]] for r in page["ResultSet"]["Rows"])
    return ex, rows


def _failure(ex) -> tuple:
    """(state, ErrorCategory, ErrorType) of a query execution: the structured refusal, never the
    free-text message, which Athena does not keep stable."""
    err = ex["Status"].get("AthenaError") or {}
    return ex["Status"]["State"], err.get("ErrorCategory"), err.get("ErrorType")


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
