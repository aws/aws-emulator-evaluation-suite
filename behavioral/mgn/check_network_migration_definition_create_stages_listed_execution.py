"""network-migration-definition-create-stages-listed-execution."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "network-migration-definition-create-stages-listed-execution"
GROUP = "read-after-write"
SERVICES = ["mgn"]

_SOURCE_KEY = "inputs/topology.json"
_DEFINITION_ID = re.compile(r"nmd-[0-9a-zA-Z]{17}")
_EXECUTION_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _not_found(call):
    """The (code, message) a not-found refusal of ``call`` carries; any success raises."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, the call answered {answer!r}")


def _bucket_with_source(ctx):
    s3 = ctx.client("s3")
    name = ctx.unique_name("sim2real-mgn-raw-").lower()
    location = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}
    }
    s3.create_bucket(Bucket=name, **location)

    def _empty_and_delete():
        try:
            s3.delete_object(Bucket=name, Key=_SOURCE_KEY)
            s3.delete_bucket(Bucket=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchBucket":
                raise

    ctx.on_cleanup(_empty_and_delete)
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_object(Bucket=name, Key=_SOURCE_KEY, Body=b"{}")
    return name


def _delete_and_wait(mgn, nmd_id):
    """Delete the definition (absent already is fine) and wait until reads report it gone."""
    try:
        mgn.delete_network_migration_definition(networkMigrationDefinitionID=nmd_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    for _ in range(20):
        try:
            mgn.get_network_migration_definition(networkMigrationDefinitionID=nmd_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError("the definition was still readable 40 s after its delete")


def _executions(mgn, nmd_id, **extra):
    items, token = [], None
    for _ in range(20):
        page = mgn.list_network_migration_executions(
            networkMigrationDefinitionID=nmd_id, **extra, **({"nextToken": token} if token else {})
        )
        items.extend(page["items"])
        token = page.get("nextToken")
        if not token:
            return items
    raise AssertionError("ListNetworkMigrationExecutions kept returning a nextToken after 20 pages")


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Creating a network migration definition stages one PENDING execution at the MAPPING stage that
    the next ListNetworkMigrationExecutions shows under that definition; after the delete it is refused.
    """
    mgn = ctx.client("mgn")
    bucket = _bucket_with_source(ctx)

    created = mgn.create_network_migration_definition(
        name=ctx.unique_name("sim2real-mgn-raw-"),
        sourceConfigurations=[
            {
                "sourceEnvironment": "LOGICAL_MODEL",
                "sourceS3Configuration": {
                    "s3Bucket": bucket, "s3BucketOwner": ctx.account, "s3Key": _SOURCE_KEY,
                },
            }
        ],
        targetS3Configuration={"s3Bucket": bucket, "s3BucketOwner": ctx.account},
        targetNetwork={
            "topology": "ISOLATED_VPC",
            "inboundCidr": "10.61.0.0/24",
            "outboundCidr": "10.61.1.0/24",
            "inspectionCidr": "10.61.2.0/24",
        },
        tags={"sim2real": CHECK},
    )
    nmd_id = created["networkMigrationDefinitionID"]
    ctx.on_cleanup(lambda nid=nmd_id: _delete_and_wait(mgn, nid))
    assert _DEFINITION_ID.fullmatch(nmd_id), (
        f"the definition id is not nmd- plus 17 alphanumerics (length {len(nmd_id)})"
    )

    deadline = time.monotonic() + 60
    listed = _executions(mgn, nmd_id)
    while not listed and time.monotonic() < deadline:
        time.sleep(2)
        listed = _executions(mgn, nmd_id)
    assert len(listed) == 1, f"expected exactly one staged execution, listed {len(listed)}: {listed!r}"
    execution = listed[0]
    exec_id = execution["networkMigrationExecutionID"]
    assert _EXECUTION_ID.fullmatch(exec_id), (
        f"the execution id is not a lowercase UUID (length {len(exec_id)})"
    )
    assert execution["networkMigrationDefinitionID"] == nmd_id, (
        "the listed execution names another definition "
        f"({execution['networkMigrationDefinitionID'] == nmd_id} for a match)"
    )
    summary = (execution.get("status"), execution.get("stage"), execution.get("activity"))
    assert summary == ("PENDING", "MAPPING", "MAPPING"), (
        f"a new definition's execution had (status, stage, activity) {summary!r}, "
        "expected ('PENDING', 'MAPPING', 'MAPPING')"
    )

    # The same execution is selected by its own id, and by its status, and not by another status.
    by_id = _executions(mgn, nmd_id, filters={"networkMigrationExecutionIDs": [exec_id]})
    assert [e["networkMigrationExecutionID"] for e in by_id] == [exec_id], (
        f"filtering on the execution's own id listed {len(by_id)} item(s)"
    )
    by_status = _executions(mgn, nmd_id, filters={"networkMigrationExecutionStatuses": ["PENDING"]})
    assert [e["networkMigrationExecutionID"] for e in by_status] == [exec_id], (
        f"filtering on PENDING listed {len(by_status)} item(s), expected the one execution"
    )
    finished = _executions(
        mgn, nmd_id, filters={"networkMigrationExecutionStatuses": ["SUCCEEDED", "FAILED"]}
    )
    assert finished == [], f"filtering on SUCCEEDED/FAILED listed {finished!r} for a fresh definition"

    # Repeated reads with nothing started leave the execution exactly as it was.
    again = _executions(mgn, nmd_id)
    assert again == listed, f"a second listing differs from the first: {again!r} vs {listed!r}"

    _delete_and_wait(mgn, nmd_id)
    code, message = _not_found(
        lambda: mgn.list_network_migration_executions(networkMigrationDefinitionID=nmd_id)
    )
    assert code == "ResourceNotFoundException", (
        f"listing a deleted definition's executions answered {code!r}, expected ResourceNotFoundException"
    )
    message = message or ""
    assert message.startswith("NetworkMigrationDefinition with Id: '"), (
        f"the not-found message does not open with the definition label: {message.replace(nmd_id, '<id>')!r}"
    )
    assert message.endswith("' was not found"), (
        f"the not-found message does not close with ' was not found': {message.replace(nmd_id, '<id>')!r}"
    )
    assert nmd_id in message, "the not-found message does not name the deleted definition's id"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
