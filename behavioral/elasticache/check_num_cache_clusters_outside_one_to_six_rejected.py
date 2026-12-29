"""num-cache-clusters-outside-one-to-six-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "num-cache-clusters-outside-one-to-six-rejected"
GROUP = "replication-group-shape"
SERVICES = ["elasticache"]


def _answer_of_refusal(call) -> tuple[str, str]:
    """The error code and message ``call`` is refused with; an accepted call raises here."""
    try:
        out = call()
    except ClientError as err:
        body = err.response["Error"]
        return body["Code"], body["Message"]
    raise AssertionError(f"a refusal was expected, the service answered {out!r}")


def _ensure_absent(ctx, ec, rg_id: str) -> None:
    """Delete ``rg_id`` if a create went through, then read until the group is gone."""
    left = ctx.time_left()
    budget = 1200.0 if left is None else max(5.0, min(1200.0, left - 30.0))
    deadline = time.monotonic() + budget
    deleting = False
    wait_s = 2.0
    while True:
        try:
            groups = ec.describe_replication_groups(ReplicationGroupId=rg_id)["ReplicationGroups"]
        except ClientError as err:
            if err.response["Error"]["Code"] == "ReplicationGroupNotFoundFault":
                return
            raise
        status = groups[0]["Status"]
        if not deleting and status in ("available", "create-failed"):
            ec.delete_replication_group(ReplicationGroupId=rg_id)
            deleting = True
        if time.monotonic() > deadline:
            raise AssertionError(f"replication group never went away; status {status!r}")
        time.sleep(wait_s)
        wait_s = min(wait_s * 2, 20.0)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A cluster-mode-disabled group holds 1 to 6 clusters (a primary and 0 to 5 replicas): 0 and 7
    are refused with InvalidParameterValue as a replica count and create nothing, while 1 and 6 reach
    the subnet group lookup.
    """
    ec = ctx.client("elasticache")
    rg_id = ctx.unique_name("sim2real-ncc-")
    # Never created: a request that clears validation fails on this lookup instead of building nodes.
    absent_sng = ctx.unique_name("sim2real-ncc-nosng-")

    def create_with(clusters: int):
        return ec.create_replication_group(
            ReplicationGroupId=rg_id,
            ReplicationGroupDescription="sim2real cluster count ceiling",
            Engine="valkey",
            CacheNodeType="cache.t4g.micro",
            NumCacheClusters=clusters,
            CacheSubnetGroupName=absent_sng,
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        )

    ctx.on_cleanup(lambda: _ensure_absent(ctx, ec, rg_id))

    seven = _answer_of_refusal(lambda: create_with(7))
    assert seven == (
        "InvalidParameterValue",
        "The number of replicas per node group must be within 0 and 5.",
    ), f"seven cache clusters were answered with {seven!r}"

    zero = _answer_of_refusal(lambda: create_with(0))
    assert zero == (
        "InvalidParameterValue",
        "The number of replicas per node group must be within 0 and 5.",
    ), f"zero cache clusters were answered with {zero!r}"

    read_back = _answer_of_refusal(lambda: ec.describe_replication_groups(ReplicationGroupId=rg_id))
    assert read_back == (
        "ReplicationGroupNotFoundFault",
        f"ReplicationGroup {rg_id} not found.",
    ), f"the refused identifier read back as {read_back!r}"

    six = _answer_of_refusal(lambda: create_with(6))
    assert six == (
        "CacheSubnetGroupNotFoundFault",
        f"Cache subnet group '{absent_sng}' does not exist.",
    ), f"six cache clusters did not clear the count check to the subnet lookup: {six!r}"

    one = _answer_of_refusal(lambda: create_with(1))
    assert one == (
        "CacheSubnetGroupNotFoundFault",
        f"Cache subnet group '{absent_sng}' does not exist.",
    ), f"one cache cluster did not clear the count check to the subnet lookup: {one!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
