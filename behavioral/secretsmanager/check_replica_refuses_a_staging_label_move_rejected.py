"""replica-refuses-a-staging-label-move-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "replica-refuses-a-staging-label-move-rejected"
GROUP = "replication"
SERVICES = ["secretsmanager"]

_OLD = "e58c2a71-0d94-4b3f-9a6c-17f4d2b8e0c6"
_NEW = "2b9f7d03-6e18-4c5a-8d21-c0a4e9f3b716"


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises, quoting the answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {answer!r}")


def _poll(read, what: str, budget_s: float):
    deadline = time.monotonic() + budget_s
    while True:
        got = read()
        if got:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not hold within {budget_s:.0f}s")
        time.sleep(2)


def _current(client, name: str):
    """(VersionId, SecretString) under AWSCURRENT, or None while the secret is not readable."""
    try:
        got = client.get_secret_value(SecretId=name, VersionStage="AWSCURRENT")
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return None
        raise
    return got["VersionId"], got["SecretString"]


def _drop_replica(primary, replica, arn: str, name: str, region: str, budget_s: float) -> None:
    """Remove the replica Region and wait until the replica no longer exists there."""
    primary.remove_regions_from_replication(SecretId=arn, RemoveReplicaRegions=[region])

    def absent() -> bool:
        try:
            replica.describe_secret(SecretId=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return True
            raise
        return False

    _poll(absent, f"the replica in {region} being removed", budget_s)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A replica secret refuses UpdateSecretVersionStage and keeps serving its replicated AWSCURRENT,
    while the same move made on the primary reaches the replica.
    """
    sm = ctx.client("secretsmanager")
    # A replica needs a second Region: us-east-1, or us-west-2 when the check runs in us-east-1.
    replica_region = "us-east-1" if ctx.region != "us-east-1" else "us-west-2"
    smr = ctx.client("secretsmanager", region=replica_region)
    name = ctx.unique_name("sim2real-behav-sm-repstage-")

    arn = sm.create_secret(
        Name=name,
        SecretString="old-value",
        ClientRequestToken=_OLD,
        Description="sim2real-behav",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["ARN"]
    ctx.on_cleanup(
        _teardown(
            lambda: sm.delete_secret(SecretId=arn, ForceDeleteWithoutRecovery=True),
            "ResourceNotFoundException",
        )
    )

    arn_form = (
        rf"arn:aws:secretsmanager:{re.escape(ctx.region)}:{re.escape(ctx.account)}"
        rf":secret:{re.escape(name)}-[A-Za-z0-9]{{6}}"
    )
    assert re.fullmatch(arn_form, arn), (
        "CreateSecret's ARN is not arn:aws:secretsmanager:<this Region>:<this account>:secret:"
        f"<name>-<6 alphanumerics> ({len(arn)} chars)"
    )
    sm.put_secret_value(
        SecretId=arn, SecretString="new-value", ClientRequestToken=_NEW, VersionStages=["NEXT"]
    )

    sm.replicate_secret_to_regions(SecretId=arn, AddReplicaRegions=[{"Region": replica_region}])
    ctx.on_cleanup(
        _teardown(
            lambda: _drop_replica(sm, smr, arn, name, replica_region, min(240.0, ctx.time_left())),
            "ResourceNotFoundException",
        )
    )

    def synced():
        rows = sm.describe_secret(SecretId=arn).get("ReplicationStatus", [])
        row = next((r for r in rows if r["Region"] == replica_region), None)
        assert row is None or row["Status"] != "Failed", f"replication failed: {row!r}"
        return row if row and row["Status"] == "InSync" else None

    _poll(synced, f"replication to {replica_region} reaching InSync", min(180.0, ctx.time_left()))
    before = _poll(
        lambda: _current(smr, name), "the replica serving AWSCURRENT", min(120.0, ctx.time_left())
    )
    assert before == (_OLD, "old-value"), f"the replica's AWSCURRENT before the move is {before!r}"

    refused = _refusal(
        lambda: smr.update_secret_version_stage(
            SecretId=name, VersionStage="AWSCURRENT", MoveToVersionId=_NEW, RemoveFromVersionId=_OLD
        )
    )
    assert refused == (
        "InvalidParameterException",
        "Operation not permitted on a replica secret. Call must be made in primary secret's region.",
    ), f"the move at the replica gave {refused!r}"

    after = _current(smr, name)
    assert after == (_OLD, "old-value"), (
        f"the refused move still changed the replica's AWSCURRENT: {after!r}"
    )
    primary_current = _current(sm, arn)
    assert primary_current == (_OLD, "old-value"), (
        f"a move refused at the replica changed the primary's AWSCURRENT: {primary_current!r}"
    )

    sm.update_secret_version_stage(
        SecretId=arn, VersionStage="AWSCURRENT", MoveToVersionId=_NEW, RemoveFromVersionId=_OLD
    )
    followed = _poll(
        lambda: _current(smr, name) == (_NEW, "new-value"),
        "the replica following the move made on the primary",
        min(120.0, ctx.time_left()),
    )
    assert followed is True, f"the replica never served the moved AWSCURRENT: {followed!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
