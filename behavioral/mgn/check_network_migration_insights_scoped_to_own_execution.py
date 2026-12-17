"""network-migration-insights-scoped-to-own-execution."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "network-migration-insights-scoped-to-own-execution"
GROUP = "validation"
SERVICES = ["mgn"]

_MODEL_KEY = "topology/logical-model.json"
_DEFINITION_ID = re.compile(r"nmd-[0-9a-zA-Z]{17}")
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _budget(ctx, floor: float, cap: float) -> float:
    left = ctx.time_left()
    if left is None:
        return cap
    return max(floor, min(cap, left - 30))


def _wait_for(read, done, budget_s: float):
    """Call ``read`` every two seconds until ``done`` accepts its value or ``budget_s`` elapses."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value) or time.monotonic() > deadline:
            return value
        time.sleep(2)


def _error_of(call):
    """The (code, message) of the refusal ``call`` meets; an accepted call fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    raise AssertionError(f"the call was accepted where a refusal was expected: {answer!r}")


def _model_bucket(ctx):
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-behav-mgn-scope-").lower()
    # CreateBucket names a LocationConstraint everywhere except us-east-1.
    extra = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}
    }
    s3.create_bucket(Bucket=bucket, **extra)

    def _drop():
        try:
            s3.delete_object(Bucket=bucket, Key=_MODEL_KEY)
            s3.delete_bucket(Bucket=bucket)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchBucket":
                raise

    ctx.on_cleanup(_drop)
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_object(Bucket=bucket, Key=_MODEL_KEY, Body=b"{}", ContentType="application/json")
    return bucket


def _is_gone(mgn, nmd_id) -> bool:
    try:
        mgn.get_network_migration_definition(networkMigrationDefinitionID=nmd_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return True
        raise
    return False


def _delete_definition(ctx, mgn, nmd_id):
    """Delete one definition (already deleted is fine) and wait until it reads as not found."""
    try:
        mgn.delete_network_migration_definition(networkMigrationDefinitionID=nmd_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    if not _wait_for(lambda: _is_gone(mgn, nmd_id), bool, _budget(ctx, 20, 60)):
        raise AssertionError("a deleted definition still answered GetNetworkMigrationDefinition")


def _definition(ctx, mgn, bucket, octet: int):
    """Create a definition on the shared model and return (its id, its one execution id)."""
    made = mgn.create_network_migration_definition(
        name=ctx.unique_name("sim2real-behav-mgn-scope-nmd-"),
        sourceConfigurations=[{
            "sourceEnvironment": "LOGICAL_MODEL",
            "sourceS3Configuration": {"s3Bucket": bucket, "s3BucketOwner": ctx.account, "s3Key": _MODEL_KEY},
        }],
        targetS3Configuration={"s3Bucket": bucket, "s3BucketOwner": ctx.account},
        targetNetwork={
            "topology": "ISOLATED_VPC",
            "inboundCidr": f"10.{octet}.0.0/24",
            "outboundCidr": f"10.{octet}.1.0/24",
            "inspectionCidr": f"10.{octet}.2.0/24",
        },
        tags={"sim2real": CHECK},
    )
    nmd_id = made["networkMigrationDefinitionID"]
    ctx.on_cleanup(lambda nid=nmd_id: _delete_definition(ctx, mgn, nid))
    assert _DEFINITION_ID.fullmatch(nmd_id), f"a definition id has an unexpected form (length {len(nmd_id)})"
    listed = _wait_for(
        lambda: mgn.list_network_migration_executions(networkMigrationDefinitionID=nmd_id)["items"],
        bool, _budget(ctx, 20, 60),
    )
    assert len(listed) == 1, f"expected one execution for a new definition, listed {len(listed)}"
    exec_id = listed[0]["networkMigrationExecutionID"]
    assert _UUID.fullmatch(exec_id), f"an execution id is not a lowercase UUID (length {len(exec_id)})"
    return nmd_id, exec_id


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Insights are listed per definition: a definition's own execution id is accepted, another
    definition's execution id named under it is not found, and a deleted definition's insights are not found.
    """
    mgn = ctx.client("mgn")
    bucket = _model_bucket(ctx)
    first_id, first_exec = _definition(ctx, mgn, bucket, 74)
    second_id, second_exec = _definition(ctx, mgn, bucket, 75)
    assert first_exec != second_exec, "two definitions were given the same execution id"

    # Control: the definition's own execution scopes the listing; no job has run, so nothing is listed.
    own = mgn.list_network_migration_insights(
        networkMigrationDefinitionID=first_id, networkMigrationExecutionID=first_exec,
    )
    assert own["items"] == [], f"an execution that ran no job listed insights: {own['items']!r}"

    code, message = _error_of(lambda: mgn.list_network_migration_insights(
        networkMigrationDefinitionID=first_id, networkMigrationExecutionID=second_exec,
    ))
    assert code == "ResourceNotFoundException", (
        f"naming another definition's execution answered {code!r}, expected ResourceNotFoundException"
    )
    wanted = f"NetworkMigrationExecution with Id: '{second_exec}' was not found"
    assert message == wanted, (
        f"the not-found message was {(message or '').replace(second_exec, '<execution>')!r}, "
        f"expected {wanted.replace(second_exec, '<execution>')!r}"
    )

    # The second definition still owns its execution: the same id is accepted under it.
    theirs = mgn.list_network_migration_insights(
        networkMigrationDefinitionID=second_id, networkMigrationExecutionID=second_exec,
    )
    assert theirs["items"] == [], f"the second definition's execution listed insights: {theirs['items']!r}"

    _delete_definition(ctx, mgn, first_id)
    code, message = _error_of(lambda: mgn.list_network_migration_insights(networkMigrationDefinitionID=first_id))
    assert code == "ResourceNotFoundException", (
        f"listing a deleted definition's insights answered {code!r}, expected ResourceNotFoundException"
    )
    wanted = f"NetworkMigrationDefinition with Id: '{first_id}' was not found"
    assert message == wanted, (
        f"the not-found message was {(message or '').replace(first_id, '<definition>')!r}, "
        f"expected {wanted.replace(first_id, '<definition>')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
