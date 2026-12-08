"""network-migration-code-generations-foreign-execution-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "network-migration-code-generations-foreign-execution-rejected"
GROUP = "validation"
SERVICES = ["mgn"]

_INPUT_KEY = "topology/site.json"
_DEF_ID = re.compile(r"nmd-[0-9a-zA-Z]{17}")
_EXEC_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _span(ctx, floor: float, cap: float) -> float:
    left = ctx.time_left()
    return cap if left is None else max(floor, min(cap, left - 45))


def _rejection(call):
    """The (code, message) ``call`` is refused with; an accepted call fails the check."""
    try:
        reply = call()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    raise AssertionError(f"the call was accepted, answering {reply!r}")


def _clear_bucket(s3, bucket: str) -> None:
    try:
        s3.delete_object(Bucket=bucket, Key=_INPUT_KEY)
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _clear_definition(mgn, nmd_id: str, budget_s: float) -> None:
    """Delete one definition and poll until reads report it not found."""
    try:
        mgn.delete_network_migration_definition(networkMigrationDefinitionID=nmd_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    limit = time.monotonic() + budget_s
    while True:
        try:
            mgn.get_network_migration_definition(networkMigrationDefinitionID=nmd_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > limit:
            raise AssertionError(f"a deleted definition still read back after {budget_s:.0f}s")
        time.sleep(2)


def _code_generations(mgn, nmd_id: str, exec_id: str) -> list:
    jobs, token = [], None
    for _ in range(25):
        req = {"networkMigrationDefinitionID": nmd_id, "networkMigrationExecutionID": exec_id}
        if token:
            req["nextToken"] = token
        page = mgn.list_network_migration_code_generations(**req)
        jobs.extend(page["items"])
        token = page.get("nextToken")
        if not token:
            return jobs
    raise AssertionError("ListNetworkMigrationCodeGenerations kept paging for 25 pages")


def _new_definition(ctx, mgn, bucket: str, second_octet: int):
    """Create a definition and return its id with the id of the execution it stages."""
    resp = mgn.create_network_migration_definition(
        name=ctx.unique_name("sim2real-behav-mgn-cg-"),
        sourceConfigurations=[{
            "sourceEnvironment": "LOGICAL_MODEL",
            "sourceS3Configuration": {"s3Bucket": bucket, "s3BucketOwner": ctx.account, "s3Key": _INPUT_KEY},
        }],
        targetS3Configuration={"s3Bucket": bucket, "s3BucketOwner": ctx.account},
        targetNetwork={
            "topology": "ISOLATED_VPC",
            "inboundCidr": f"10.{second_octet}.0.0/24",
            "outboundCidr": f"10.{second_octet}.1.0/24",
            "inspectionCidr": f"10.{second_octet}.2.0/24",
        },
        tags={"sim2real": CHECK},
    )
    nmd_id = resp["networkMigrationDefinitionID"]
    ctx.on_cleanup(lambda n=nmd_id: _clear_definition(mgn, n, _span(ctx, 20, 90)))
    assert _DEF_ID.fullmatch(nmd_id), f"definition id has an unexpected form (length {len(nmd_id)})"
    limit = time.monotonic() + _span(ctx, 20, 90)
    while True:
        items = mgn.list_network_migration_executions(networkMigrationDefinitionID=nmd_id)["items"]
        if items or time.monotonic() > limit:
            break
        time.sleep(2)
    assert len(items) == 1, f"a new definition staged {len(items)} executions: {items!r}"
    exec_id = items[0]["networkMigrationExecutionID"]
    assert _EXEC_ID.fullmatch(exec_id), f"execution id is not a lowercase UUID (length {len(exec_id)})"
    return nmd_id, exec_id


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control", "requires:mgn-initialized")
def run(ctx) -> None:
    """Code generation jobs are listed under the definition that owns the execution: each
    definition's own execution lists empty, and naming the other's execution is not found.
    """
    mgn = ctx.client("mgn")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-behav-mgn-cg-").lower()
    loc = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}
    }
    s3.create_bucket(Bucket=bucket, **loc)
    ctx.on_cleanup(lambda b=bucket: _clear_bucket(s3, b))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_object(Bucket=bucket, Key=_INPUT_KEY, Body=b"{}", ContentType="application/json")

    home_id, home_exec = _new_definition(ctx, mgn, bucket, 96)
    other_id, other_exec = _new_definition(ctx, mgn, bucket, 97)
    assert home_exec != other_exec, "two definitions staged executions with the same id"

    # Control: each definition lists its own execution's code generation jobs, none yet.
    home_jobs = _code_generations(mgn, home_id, home_exec)
    assert home_jobs == [], f"an execution with no code generation listed jobs: {home_jobs!r}"
    other_jobs = _code_generations(mgn, other_id, other_exec)
    assert other_jobs == [], f"the second definition's execution listed jobs: {other_jobs!r}"

    code, message = _rejection(lambda: mgn.list_network_migration_code_generations(
        networkMigrationDefinitionID=home_id, networkMigrationExecutionID=other_exec,
    ))
    assert code == "ResourceNotFoundException", (
        f"another definition's execution answered {code!r}, expected ResourceNotFoundException"
    )
    # The message template is graded around the id it names, whose form alone is checked.
    message = message or ""
    template = _EXEC_ID.sub("<id>", message)
    assert message.startswith("NetworkMigrationExecution with Id: '"), f"not-found message {template!r}"
    assert message.endswith("' was not found"), f"not-found message {template!r}"
    named = message[len("NetworkMigrationExecution with Id: '"):-len("' was not found")]
    assert _EXEC_ID.fullmatch(named), f"not-found message {template!r}"

    # The refusal changed nothing: the execution still lists under its own definition.
    again = mgn.list_network_migration_executions(
        networkMigrationDefinitionID=other_id,
        filters={"networkMigrationExecutionIDs": [other_exec]},
    )["items"]
    assert [e["networkMigrationExecutionID"] for e in again] == [other_exec], (
        f"the second execution no longer lists under its own definition: {again!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
