"""replicas-per-node-group-above-five-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "replicas-per-node-group-above-five-rejected"
GROUP = "replication-group-shape"
SERVICES = ["elasticache"]


def _refused(call) -> tuple[str, str]:
    """``(code, message)`` of the ClientError ``call`` raises; a success is itself a failure."""
    try:
        answer = call()
    except ClientError as err:
        return err.response["Error"]["Code"], err.response["Error"]["Message"]
    raise AssertionError(f"the request was expected to be refused but returned {answer!r}")


def _drop_if_created(ctx, ec, rg_id: str) -> None:
    """Remove ``rg_id`` should a create have been accepted, and wait until reads report it gone."""
    left = ctx.time_left()
    deadline = time.monotonic() + (1200.0 if left is None else max(5.0, min(1200.0, left - 30.0)))
    sent = False
    pause = 2.0
    while True:
        try:
            found = ec.describe_replication_groups(ReplicationGroupId=rg_id)["ReplicationGroups"][0]
        except ClientError as err:
            if err.response["Error"]["Code"] == "ReplicationGroupNotFoundFault":
                return
            raise
        if not sent and found["Status"] in ("available", "create-failed"):
            ec.delete_replication_group(ReplicationGroupId=rg_id)
            sent = True
        if time.monotonic() > deadline:
            raise AssertionError(f"replication group still listed with status {found['Status']!r}")
        time.sleep(pause)
        pause = min(pause * 2, 20.0)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A cluster-mode shard takes 0 to 5 replicas: six is refused with InvalidParameterValue before
    any lookup and leaves no group, while five passes that bound and reaches the subnet group lookup.
    """
    ec = ctx.client("elasticache")
    rg_id = ctx.unique_name("sim2real-rpng-")
    # A subnet group name nobody created: an accepted shape stops at its lookup, so nothing is built.
    no_such_subnets = ctx.unique_name("sim2real-rpng-nosng-")

    def ask(replicas: int):
        return ec.create_replication_group(
            ReplicationGroupId=rg_id,
            ReplicationGroupDescription="sim2real replicas per shard bound",
            Engine="valkey",
            CacheNodeType="cache.t4g.micro",
            ClusterMode="enabled",
            NumNodeGroups=1,
            ReplicasPerNodeGroup=replicas,
            CacheSubnetGroupName=no_such_subnets,
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        )

    ctx.on_cleanup(lambda: _drop_if_created(ctx, ec, rg_id))

    over = _refused(lambda: ask(6))
    assert over == (
        "InvalidParameterValue",
        "The number of replicas per node group must be within 0 and 5.",
    ), f"six replicas per shard were answered with {over!r}"

    after = _refused(lambda: ec.describe_replication_groups(ReplicationGroupId=rg_id))
    assert after == (
        "ReplicationGroupNotFoundFault",
        f"ReplicationGroup {rg_id} not found.",
    ), f"after the refused create the identifier read back as {after!r}"

    at_bound = _refused(lambda: ask(5))
    assert at_bound == (
        "CacheSubnetGroupNotFoundFault",
        f"Cache subnet group '{no_such_subnets}' does not exist.",
    ), f"five replicas per shard did not pass the bound to the subnet lookup: {at_bound!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
