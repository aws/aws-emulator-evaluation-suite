"""mapping-updates-of-another-definitions-execution-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "mapping-updates-of-another-definitions-execution-rejected"
GROUP = "rejected"
SERVICES = ["mgn"]

_SOURCE_KEY = "inventory/source-model.json"
_NMD = re.compile(r"^nmd-[0-9a-zA-Z]{17}$")
_EXEC = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")


def _wait_s(ctx, floor: float, ceiling: float) -> float:
    """A wait budget within what the check has left, never below ``floor``."""
    left = ctx.time_left()
    return ceiling if left is None else max(floor, min(ceiling, left - 30))


def _refusal(call):
    """``(code, message)`` of the error ``call`` raises; a success fails the check."""
    try:
        got = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"expected a refusal, the call returned {got!r}")


def _missing(mgn, nmd_id) -> bool:
    try:
        mgn.get_network_migration_definition(networkMigrationDefinitionID=nmd_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return True
        raise
    return False


def _drop_definition(ctx, mgn, nmd_id) -> None:
    """Delete a definition and poll until it reads as not found; any other error raises."""
    try:
        mgn.delete_network_migration_definition(networkMigrationDefinitionID=nmd_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + _wait_s(ctx, 20, 90)
    while not _missing(mgn, nmd_id):
        if time.monotonic() > deadline:
            raise AssertionError("a deleted network migration definition is still readable")
        time.sleep(2)


def _source_bucket(ctx) -> str:
    """A tagged bucket holding the logical model both definitions read."""
    s3 = ctx.client("s3")
    name = ctx.unique_name("sim2real-behav-mgn-mapupd-").lower()
    where = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}
    }
    s3.create_bucket(Bucket=name, **where)

    def _remove():
        try:
            s3.delete_object(Bucket=name, Key=_SOURCE_KEY)
            s3.delete_bucket(Bucket=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchBucket":
                raise

    ctx.on_cleanup(_remove)
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_object(Bucket=name, Key=_SOURCE_KEY, Body=b"{}", ContentType="application/json")
    return name


def _new_definition(ctx, mgn, bucket: str, second_octet: int):
    """Create one definition and return its id with the id of the execution it starts with."""
    made = mgn.create_network_migration_definition(
        name=ctx.unique_name("sim2real-behav-mgn-mapupd-nmd-"),
        sourceConfigurations=[{
            "sourceEnvironment": "LOGICAL_MODEL",
            "sourceS3Configuration": {
                "s3Bucket": bucket, "s3BucketOwner": ctx.account, "s3Key": _SOURCE_KEY,
            },
        }],
        targetS3Configuration={"s3Bucket": bucket, "s3BucketOwner": ctx.account},
        targetNetwork={
            "topology": "ISOLATED_VPC",
            "inboundCidr": f"10.{second_octet}.16.0/24",
            "outboundCidr": f"10.{second_octet}.32.0/24",
            "inspectionCidr": f"10.{second_octet}.48.0/24",
        },
        tags={"sim2real": CHECK},
    )
    nmd_id = made["networkMigrationDefinitionID"]
    ctx.on_cleanup(lambda d=nmd_id: _drop_definition(ctx, mgn, d))
    assert _NMD.match(nmd_id), f"definition id does not match nmd-<17 alphanumerics> (length {len(nmd_id)})"

    deadline = time.monotonic() + _wait_s(ctx, 20, 60)
    while True:
        runs = mgn.list_network_migration_executions(networkMigrationDefinitionID=nmd_id)["items"]
        if runs or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert len(runs) == 1, f"a new definition should list exactly one execution, listed {len(runs)}"
    exec_id = runs[0]["networkMigrationExecutionID"]
    assert _EXEC.match(exec_id), f"execution id is not a lowercase UUID (length {len(exec_id)})"
    return nmd_id, exec_id


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control", "requires:mgn-initialized")
def run(ctx) -> None:
    """Mapping update jobs are listed only under the definition that owns the execution: another
    definition's execution is not found there, and deleting one definition leaves the other's listing intact.
    """
    mgn = ctx.client("mgn")
    bucket = _source_bucket(ctx)
    a_id, a_exec = _new_definition(ctx, mgn, bucket, 91)
    b_id, b_exec = _new_definition(ctx, mgn, bucket, 92)
    assert a_exec != b_exec, "two definitions reported the same execution id"

    # Legal neighbour: each execution under its own definition lists no update job yet.
    for nmd_id, exec_id in ((a_id, a_exec), (b_id, b_exec)):
        jobs = mgn.list_network_migration_mapping_updates(
            networkMigrationDefinitionID=nmd_id, networkMigrationExecutionID=exec_id,
        )["items"]
        assert jobs == [], f"an execution that ran no mapping update listed jobs: {jobs!r}"

    code, message = _refusal(lambda: mgn.list_network_migration_mapping_updates(
        networkMigrationDefinitionID=a_id, networkMigrationExecutionID=b_exec,
    ))
    message = message or ""
    assert code == "ResourceNotFoundException", (
        f"an execution named under a definition that does not hold it should be not found; got {code!r}"
    )
    assert (
        message.startswith("NetworkMigrationExecution with Id: '")
        and message.endswith("' was not found")
        and b_exec in message
    ), (
        "the refusal should name the missing execution by its type and id; got "
        f"{message.replace(b_exec, '<execution>')!r}"
    )

    _drop_definition(ctx, mgn, a_id)
    code, message = _refusal(lambda: mgn.list_network_migration_mapping_updates(
        networkMigrationDefinitionID=a_id, networkMigrationExecutionID=a_exec,
    ))
    message = message or ""
    assert code == "ResourceNotFoundException", (
        f"a deleted definition's mapping updates should be not found; got {code!r}"
    )
    assert (
        message.startswith("NetworkMigrationDefinition with Id: '")
        and message.endswith("' was not found")
        and a_id in message
    ), (
        "the refusal should name the deleted definition by its type and id; got "
        f"{message.replace(a_id, '<definition>')!r}"
    )

    # The surviving definition still owns its execution, and its listing is unaffected.
    left = mgn.list_network_migration_mapping_updates(
        networkMigrationDefinitionID=b_id, networkMigrationExecutionID=b_exec,
    )["items"]
    assert left == [], f"the surviving definition's execution listed jobs: {left!r}"
    survivors = [
        r["networkMigrationExecutionID"]
        for r in mgn.list_network_migration_executions(networkMigrationDefinitionID=b_id)["items"]
    ]
    assert survivors == [b_exec], (
        f"the surviving definition should still list only its own execution; listed {len(survivors)} "
        f"(own present: {b_exec in survivors})"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
