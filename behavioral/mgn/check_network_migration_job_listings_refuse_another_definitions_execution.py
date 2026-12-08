"""network-migration-job-listings-refuse-another-definitions-execution."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "network-migration-job-listings-refuse-another-definitions-execution"
GROUP = "error-semantics"
SERVICES = ["mgn"]

_EXPORT_KEY = "exports/network.json"
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_NMD = re.compile(r"nmd-[0-9a-zA-Z]{17}")
_LISTINGS = (
    "list_network_migration_code_generation_segments",
    "list_network_migration_deployments",
    "list_network_migration_deployed_stacks",
)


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


def _refusal(call):
    """``(code, message)`` of the refusal ``call`` raises; a success raises naming what came back."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, the call answered {answer!r}")


def _budget(ctx, floor_s: float, cap_s: float) -> float:
    left = ctx.time_left()
    return cap_s if left is None else max(floor_s, min(cap_s, left - 30))


def _export_bucket(ctx):
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-behav-mgn-own-").lower()
    where = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}
    }
    s3.create_bucket(Bucket=bucket, **where)
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_object(Bucket=bucket, Key=_EXPORT_KEY, Body=b'{"segments": []}')
    ctx.on_cleanup(_teardown(lambda: s3.delete_object(Bucket=bucket, Key=_EXPORT_KEY), "NoSuchBucket"))
    return bucket


def _gone(ctx, mgn, nmd_id):
    """Delete the definition and poll until a read reports it not found."""
    try:
        mgn.delete_network_migration_definition(networkMigrationDefinitionID=nmd_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + _budget(ctx, 20, 90)
    while True:
        try:
            mgn.get_network_migration_definition(networkMigrationDefinitionID=nmd_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError("a deleted network migration definition was still readable")
        time.sleep(2)


def _definition(ctx, mgn, account, bucket, octet):
    """A definition of this check's own and the one execution it stages."""
    nmd_id = mgn.create_network_migration_definition(
        name=ctx.unique_name("sim2real-behav-mgn-scope-"),
        sourceConfigurations=[{
            "sourceEnvironment": "LOGICAL_MODEL",
            "sourceS3Configuration": {"s3Bucket": bucket, "s3BucketOwner": account, "s3Key": _EXPORT_KEY},
        }],
        targetS3Configuration={"s3Bucket": bucket, "s3BucketOwner": account},
        targetNetwork={
            "topology": "ISOLATED_VPC",
            "inboundCidr": f"10.{octet}.0.0/24",
            "outboundCidr": f"10.{octet}.1.0/24",
            "inspectionCidr": f"10.{octet}.2.0/24",
        },
        tags={"sim2real": CHECK},
    )["networkMigrationDefinitionID"]
    ctx.on_cleanup(lambda nid=nmd_id: _gone(ctx, mgn, nid))
    assert _NMD.fullmatch(nmd_id), f"the definition id is not nmd- plus 17 alphanumerics: {len(nmd_id)} chars"

    deadline = time.monotonic() + _budget(ctx, 20, 60)
    while True:
        staged = [
            item
            for page in mgn.get_paginator("list_network_migration_executions").paginate(
                networkMigrationDefinitionID=nmd_id
            )
            for item in page["items"]
        ]
        if staged or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert len(staged) == 1, f"a new definition staged {len(staged)} executions, expected one"
    exec_id = staged[0]["networkMigrationExecutionID"]
    assert _UUID.fullmatch(exec_id), f"the execution id is not a lowercase UUID: {len(exec_id)} chars"
    return nmd_id, exec_id


def _all_items(mgn, operation, nmd_id, exec_id):
    """Every item across every page of ``operation`` for one definition's execution."""
    pages = mgn.get_paginator(operation).paginate(
        networkMigrationDefinitionID=nmd_id, networkMigrationExecutionID=exec_id,
        PaginationConfig={"PageSize": 10},
    )
    return [item for page in pages for item in page["items"]]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control", "requires:mgn-initialized")
def run(ctx) -> None:
    """Code generation segments, deployments and deployed stacks list only under the definition that
    staged the execution: another definition's execution id is not found there, and deleting that
    other definition leaves this one's job listings answering empty.
    """
    mgn = ctx.client("mgn")
    account = ctx.client("sts").get_caller_identity()["Account"]
    bucket = _export_bucket(ctx)
    first_id, first_exec = _definition(ctx, mgn, account, bucket, 93)
    second_id, second_exec = _definition(ctx, mgn, account, bucket, 94)
    assert first_id != second_id, "two creates returned the same definition id"
    assert first_exec != second_exec, "two definitions staged the same execution id"

    # Control: each definition's own execution lists every job kind, empty before any job ran.
    for operation in _LISTINGS:
        for nmd_id, exec_id in ((first_id, first_exec), (second_id, second_exec)):
            items = _all_items(mgn, operation, nmd_id, exec_id)
            assert items == [], f"{operation} on an execution that ran no job listed {items!r}"

    # The second definition's execution named under the first is not found by every listing.
    for operation in _LISTINGS:
        code, message = _refusal(lambda op=operation: _all_items(mgn, op, first_id, second_exec))
        assert code == "ResourceNotFoundException", (
            f"{operation} with another definition's execution answered {code!r}, "
            "expected ResourceNotFoundException"
        )
        message = message or ""
        assert (
            message.startswith("NetworkMigrationExecution with Id: '")
            and message.endswith("' was not found")
            and second_exec in message
        ), (
            f"{operation} not-found message was {message.replace(second_exec, '<execution>')!r}, "
            "expected \"NetworkMigrationExecution with Id: '<execution>' was not found\""
        )

    # Deleting the second definition removes its execution and leaves the first one's intact.
    _gone(ctx, mgn, second_id)
    for operation in _LISTINGS:
        code, message = _refusal(lambda op=operation: _all_items(mgn, op, second_id, second_exec))
        assert code == "ResourceNotFoundException", (
            f"{operation} under a deleted definition answered {code!r}, expected ResourceNotFoundException"
        )
        message = message or ""
        assert (
            message.startswith("NetworkMigrationDefinition with Id: '")
            and message.endswith("' was not found")
            and second_id in message
        ), (
            f"{operation} under a deleted definition said {message.replace(second_id, '<definition>')!r}, "
            "expected \"NetworkMigrationDefinition with Id: '<definition>' was not found\""
        )
        items = _all_items(mgn, operation, first_id, first_exec)
        assert items == [], f"{operation} on the remaining definition's execution listed {items!r}"
    still = mgn.get_network_migration_definition(networkMigrationDefinitionID=first_id)
    assert still["networkMigrationDefinitionID"] == first_id, (
        "the remaining definition reads back under another id"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
