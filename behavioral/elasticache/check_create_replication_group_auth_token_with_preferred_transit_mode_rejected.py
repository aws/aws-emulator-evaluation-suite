"""create-replication-group-auth-token-with-preferred-transit-mode-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-replication-group-auth-token-with-preferred-transit-mode-rejected"
GROUP = "replication-group-authentication"
SERVICES = ["elasticache"]

# Sixteen printable characters from the permitted set.
_TOKEN = "Sim2realToken-16"
_SHORT_TOKEN = _TOKEN[:-1]


def _refused(call) -> tuple[str, str]:
    """The (code, message) ``call`` is refused with; an accepted call raises with its answer."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the request was accepted, not refused: {answer!r}")


def _deadline(ctx, wanted: float) -> float:
    left = ctx.time_left()
    left = 1800.0 if left is None else left
    return time.monotonic() + max(5.0, min(wanted, left - 90.0))


def _delete_group_if_made(ctx, ec, group_id: str) -> None:
    """Remove a group the refused request should never have made, waiting until it is gone."""
    until = _deadline(ctx, 1500.0)
    pause = 2.0
    requested = False
    while True:
        try:
            group = ec.describe_replication_groups(ReplicationGroupId=group_id)["ReplicationGroups"][0]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ReplicationGroupNotFoundFault":
                return
            raise
        if not requested and group["Status"] in ("available", "create-failed"):
            ec.delete_replication_group(ReplicationGroupId=group_id)
            requested = True
        if time.monotonic() > until:
            raise AssertionError(f"group {group_id} still present with status {group['Status']!r}")
        time.sleep(pause)
        pause = min(pause * 2, 15.0)


def _delete_subnet_group(ec, name: str) -> None:
    try:
        ec.delete_cache_subnet_group(CacheSubnetGroupName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "CacheSubnetGroupNotFoundFault":
            raise


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An AUTH token with TransitEncryptionMode preferred is refused with nothing made; with
    required, a fifteen-character token is refused for its length instead of its mode.

    Reference: https://docs.aws.amazon.com/AmazonElastiCache/latest/dg/auth.html
    """
    ec = ctx.client("elasticache")
    net = ctx.network()
    subnet_group = ctx.unique_name("sim2real-authmode-sn-")
    group_id = ctx.unique_name("sim2real-authmode-")

    ec.create_cache_subnet_group(
        CacheSubnetGroupName=subnet_group,
        CacheSubnetGroupDescription="sim2real auth token transit mode",
        SubnetIds=net.subnet_ids[:2],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda n=subnet_group: _delete_subnet_group(ec, n))

    listed = ec.describe_cache_subnet_groups(CacheSubnetGroupName=subnet_group)["CacheSubnetGroups"]
    held = sorted(s["SubnetIdentifier"] for s in listed[0]["Subnets"])
    assert held == sorted(net.subnet_ids[:2]), (
        f"the subnet group the request names holds {held!r}, not the two subnets it was given"
    )

    def create(mode: str, token: str) -> dict:
        return ec.create_replication_group(
            ReplicationGroupId=group_id,
            ReplicationGroupDescription="sim2real auth token transit mode",
            Engine="valkey",
            CacheNodeType="cache.t4g.micro",
            NumCacheClusters=1,
            TransitEncryptionEnabled=True,
            TransitEncryptionMode=mode,
            AuthToken=token,
            CacheSubnetGroupName=subnet_group,
            SecurityGroupIds=[net.security_group_id],
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        )

    # Registered before the refused requests, so a target that accepts one does not leak it.
    ctx.on_cleanup(lambda g=group_id: _delete_group_if_made(ctx, ec, g), holds_earlier=True)

    got = _refused(lambda: create("preferred", _TOKEN))
    assert got == (
        "InvalidParameterCombination",
        "Transit encryption preferred is not supported with access control enabled clusters.",
    ), f"an AUTH token with TransitEncryptionMode 'preferred' was refused as {got!r}"

    absent = _refused(lambda: ec.describe_replication_groups(ReplicationGroupId=group_id))
    assert absent == (
        "ReplicationGroupNotFoundFault",
        f"ReplicationGroup {group_id} not found.",
    ), f"after the refusal the group id read back as {absent!r}"

    twin = _refused(lambda: create("required", _SHORT_TOKEN))
    assert twin == (
        "InvalidParameterValue",
        "Invalid AuthToken provided.",
    ), f"mode 'required' with a {len(_SHORT_TOKEN)}-character token was refused as {twin!r}"

    still = _refused(lambda: ec.describe_replication_groups(ReplicationGroupId=group_id))
    assert still == absent, f"after the second refusal the group id read back as {still!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
