"""replication-changes-advance-last-changed-date."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'replication-changes-advance-last-changed-date'
GROUP = 'replication'
SERVICES = ['secretsmanager']


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises, except on ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _secret(ctx, sm, name, **kwargs):
    """Create a secret and register its force-delete."""
    resp = sm.create_secret(Name=name, **kwargs)
    ctx.on_cleanup(_teardown(
        lambda arn=resp["ARN"]: sm.delete_secret(SecretId=arn, ForceDeleteWithoutRecovery=True),
        "ResourceNotFoundException",
    ))
    return resp


def _replica_gone(sm2, name):
    try:
        sm2.describe_secret(SecretId=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return True
        raise
    return False


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Adding and removing a replica Region modifies the secret, so each advances the primary's
    LastChangedDate ("the last date and time that this secret was modified in any way").

    Reference: https://docs.aws.amazon.com/secretsmanager/latest/apireference/API_DescribeSecret.html
    """
    sm = ctx.client("secretsmanager")
    replica_region = "us-east-2" if ctx.region != "us-east-2" else "us-west-2"
    sm2 = ctx.client("secretsmanager", region=replica_region)
    name = ctx.unique_name("sim2real-behav-replcd-")
    secret = _secret(ctx, sm, name, SecretString="v")
    ctx.on_cleanup(_teardown(
        lambda: sm.remove_regions_from_replication(SecretId=secret["ARN"],
                                                   RemoveReplicaRegions=[replica_region]),
        "ResourceNotFoundException", "InvalidParameterException",
    ))
    created = sm.describe_secret(SecretId=name)["LastChangedDate"]
    time.sleep(2)

    sm.replicate_secret_to_regions(SecretId=name, AddReplicaRegions=[{"Region": replica_region}])
    deadline = time.monotonic() + 120
    while True:
        status = sm.describe_secret(SecretId=name).get("ReplicationStatus", [])
        if any(s.get("Status") == "InSync" for s in status) or time.monotonic() > deadline:
            break
        time.sleep(3)
    assert [s.get("Status") for s in status] == ["InSync"], f"replica never synced: {status!r}"
    after_add = sm.describe_secret(SecretId=name)["LastChangedDate"]
    assert after_add > created, (
        f"adding a replica Region left LastChangedDate at {after_add!r} (created {created!r})"
    )
    time.sleep(2)

    sm.remove_regions_from_replication(SecretId=name, RemoveReplicaRegions=[replica_region])
    after_remove = sm.describe_secret(SecretId=name)["LastChangedDate"]
    assert after_remove > after_add, (
        f"removing the replica Region left LastChangedDate at {after_remove!r} (was {after_add!r})"
    )
    deadline = time.monotonic() + 60
    while not _replica_gone(sm2, name):
        assert time.monotonic() < deadline, "the removed replica still answers DescribeSecret"
        time.sleep(3)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
