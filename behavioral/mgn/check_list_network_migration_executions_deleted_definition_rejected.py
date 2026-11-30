"""list-network-migration-executions-deleted-definition-rejected."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-network-migration-executions-deleted-definition-rejected"
GROUP = "state"
SERVICES = ["mgn"]

_MODEL_KEY = "network-model/logical.json"
_NMD_ID = re.compile(r"nmd-[0-9a-zA-Z]{17}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn):
    """The (code, message) ``fn`` is refused with; a success fails the check, naming the answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but it succeeded: {answer!r}")


def _expect_definition_not_found(fn, nmd_id, what):
    """``fn`` is refused with ResourceNotFoundException whose message names the definition ``nmd_id``."""
    code, message = _refusal(fn)
    assert code == "ResourceNotFoundException", f"{what} answered {code!r}: {message!r}"
    assert (
        message.startswith("NetworkMigrationDefinition with Id: '")
        and message.endswith("' was not found")
        and nmd_id in message
    ), f"{what} must be refused naming the definition, got {message!r}"


def _bucket(ctx, s3):
    """A private bucket of the check's own holding the logical network model the definition reads."""
    name = ctx.unique_name("sim2real-mgn-nmx-").lower()
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=name)
    else:
        s3.create_bucket(Bucket=name, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=name), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_object(Bucket=name, Key=_MODEL_KEY, Body=b"{}")
    ctx.on_cleanup(
        _teardown(lambda: s3.delete_object(Bucket=name, Key=_MODEL_KEY), "NoSuchBucket", "NoSuchKey")
    )
    return name


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control", "requires:mgn-initialized")
def run(ctx) -> None:
    """A live definition lists its own staged execution, filterable by id; once the definition is
    deleted, listing its executions fails with ResourceNotFoundException naming it, as for an id
    that was never issued.
    """
    mgn = ctx.client("mgn")
    bucket = _bucket(ctx, ctx.client("s3"))

    nmd_id = mgn.create_network_migration_definition(
        name=ctx.unique_name("sim2real-mgn-nmx-def-"),
        sourceConfigurations=[
            {
                "sourceEnvironment": "LOGICAL_MODEL",
                "sourceS3Configuration": {
                    "s3Bucket": bucket, "s3BucketOwner": ctx.account, "s3Key": _MODEL_KEY,
                },
            }
        ],
        targetS3Configuration={"s3Bucket": bucket, "s3BucketOwner": ctx.account},
        targetNetwork={
            "topology": "ISOLATED_VPC",
            "inboundCidr": "10.64.0.0/24",
            "outboundCidr": "10.64.1.0/24",
            "inspectionCidr": "10.64.2.0/24",
        },
        tags={"sim2real": CHECK},
    )["networkMigrationDefinitionID"]
    assert _NMD_ID.fullmatch(nmd_id), (
        f"CreateNetworkMigrationDefinition returned an id outside the model pattern: {nmd_id!r}"
    )
    ctx.on_cleanup(
        _teardown(
            lambda d=nmd_id: mgn.delete_network_migration_definition(networkMigrationDefinitionID=d),
            "ResourceNotFoundException",
        )
    )

    deadline = time.monotonic() + 60
    while True:
        items = mgn.list_network_migration_executions(networkMigrationDefinitionID=nmd_id)["items"]
        if items:
            break
        if time.monotonic() > deadline:
            raise AssertionError("the new definition never listed an execution")
        time.sleep(1)
    assert len(items) == 1, f"a new definition must list exactly one execution, got {items!r}"
    execution = items[0]
    assert execution["networkMigrationDefinitionID"] == nmd_id, (
        f"the execution must belong to the definition it is listed under, got {execution!r}"
    )
    execution_id = execution["networkMigrationExecutionID"]
    assert str(uuid.UUID(execution_id)) == execution_id, f"execution id is not a UUID: {execution_id!r}"

    by_id = mgn.list_network_migration_executions(
        networkMigrationDefinitionID=nmd_id, filters={"networkMigrationExecutionIDs": [execution_id]}
    )["items"]
    assert [e["networkMigrationExecutionID"] for e in by_id] == [execution_id], (
        f"filtering by the execution's own id must return it alone, got {by_id!r}"
    )
    other = mgn.list_network_migration_executions(
        networkMigrationDefinitionID=nmd_id,
        filters={"networkMigrationExecutionIDs": [str(uuid.uuid4())]},
    )["items"]
    assert other == [], f"filtering by an id the definition never had must return nothing, got {other!r}"

    mgn.delete_network_migration_definition(networkMigrationDefinitionID=nmd_id)

    _expect_definition_not_found(
        lambda: mgn.get_network_migration_definition(networkMigrationDefinitionID=nmd_id),
        nmd_id,
        "reading the deleted definition",
    )
    _expect_definition_not_found(
        lambda: mgn.list_network_migration_executions(networkMigrationDefinitionID=nmd_id),
        nmd_id,
        "listing executions of the deleted definition",
    )
    never = "nmd-00000000000000000"
    _expect_definition_not_found(
        lambda: mgn.list_network_migration_executions(networkMigrationDefinitionID=never),
        never,
        "listing executions of a never-issued definition",
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
