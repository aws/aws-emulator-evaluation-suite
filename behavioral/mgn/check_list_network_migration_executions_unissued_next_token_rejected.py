"""list-network-migration-executions-unissued-next-token-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-network-migration-executions-unissued-next-token-rejected"
GROUP = "pagination"
SERVICES = ["mgn"]

_DEFINITION_ID = re.compile(r"nmd-[0-9a-zA-Z]{17}")
_EXECUTION_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")

_MODEL_KEY = "network/logical-model.json"


def _refusal(call):
    """(code, message, status) of the ClientError ``call`` raises; a success raises instead."""
    try:
        answer = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message"), exc.response["ResponseMetadata"]["HTTPStatusCode"]
    raise AssertionError(f"expected the request to be refused, it answered {answer!r}")


def _gone(mgn, nmd_id, budget_s=40.0):
    """Wait until GetNetworkMigrationDefinition reports the definition absent."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            mgn.get_network_migration_definition(networkMigrationDefinitionID=nmd_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"definition still readable {budget_s}s after its delete")
        time.sleep(2)


def _drop_definition(mgn, nmd_id):
    try:
        mgn.delete_network_migration_definition(networkMigrationDefinitionID=nmd_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    _gone(mgn, nmd_id)


def _model_bucket(ctx):
    """A private bucket holding a minimal logical network model; removed at cleanup."""
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-mgn-tok-").lower()
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})

    def _remove():
        try:
            s3.delete_object(Bucket=bucket, Key=_MODEL_KEY)
            s3.delete_bucket(Bucket=bucket)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchBucket":
                raise

    ctx.on_cleanup(_remove)
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_object(Bucket=bucket, Key=_MODEL_KEY, Body=b"{}")
    return bucket


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListNetworkMigrationExecutions refuses a nextToken it never issued with ValidationException
    while an empty token lists the definition's execution, and the refusal leaves the listing as it was.
    """
    mgn = ctx.client("mgn")
    bucket = _model_bucket(ctx)

    made = mgn.create_network_migration_definition(
        name=ctx.unique_name("sim2real-mgn-tok-"),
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
            "inboundCidr": "10.44.0.0/24",
            "outboundCidr": "10.44.1.0/24",
            "inspectionCidr": "10.44.2.0/24",
        },
        tags={"sim2real": CHECK},
    )
    nmd_id = made["networkMigrationDefinitionID"]
    ctx.on_cleanup(lambda nid=nmd_id: _drop_definition(mgn, nid))
    assert _DEFINITION_ID.fullmatch(nmd_id), (
        f"the definition id is not nmd- plus 17 alphanumerics (length {len(nmd_id)})"
    )

    # Positive control: no token, then an empty token, both list the one execution.
    deadline = time.monotonic() + 60
    while True:
        before = mgn.list_network_migration_executions(networkMigrationDefinitionID=nmd_id)
        if before["items"] or time.monotonic() > deadline:
            break
        time.sleep(2)
    ids_before = [e["networkMigrationExecutionID"] for e in before["items"]]
    assert len(ids_before) == 1, f"expected one execution for a new definition, got {ids_before!r}"
    assert all(_EXECUTION_ID.fullmatch(i) for i in ids_before), (
        f"an execution id is not a lowercase UUID (lengths {[len(i) for i in ids_before]})"
    )
    assert "nextToken" not in before, f"a one-item listing carried nextToken {before.get('nextToken')!r}"
    blank = mgn.list_network_migration_executions(networkMigrationDefinitionID=nmd_id, nextToken="")
    ids_blank = [e["networkMigrationExecutionID"] for e in blank["items"]]
    assert ids_blank == ids_before, f"an empty nextToken listed {ids_blank!r}, not {ids_before!r}"

    # A plain string and a well-formed base64 document, neither issued by the service.
    for invented in ("sim2real-unissued-page-marker", "eyJwYWdlIjogMn0="):
        got = _refusal(
            lambda tok=invented: mgn.list_network_migration_executions(
                networkMigrationDefinitionID=nmd_id, nextToken=tok
            )
        )
        assert got == ("ValidationException", "Validation failed", 400), (
            f"nextToken {invented!r} was answered {got!r}, "
            "expected ('ValidationException', 'Validation failed', 400)"
        )

    after = mgn.list_network_migration_executions(networkMigrationDefinitionID=nmd_id)
    ids_after = [e["networkMigrationExecutionID"] for e in after["items"]]
    assert ids_after == ids_before, f"the listing changed after the refusals: {ids_after!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
