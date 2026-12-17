"""replication-group-listings-page-size-below-twenty-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "replication-group-listings-page-size-below-twenty-rejected"
GROUP = "pagination"
SERVICES = ["elasticache"]

_RANGE = "Invalid value for max records. Must be between 20 and 100"
_MARKER = (
    "The parameter Marker is not a valid identifier. Identifiers must begin with a letter; must"
    " contain only ASCII letters, digits, and hyphens; and must not end with a hyphen or contain"
    " two consecutive hyphens."
)
_PAGES = 10


def _refusal(fn):
    """(code, message, HTTP status) of the ClientError ``fn`` raises; a success raises."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message"), exc.response["ResponseMetadata"]["HTTPStatusCode"]
    raise AssertionError(f"expected a refusal, the call returned {result!r}")


def _group_status(ec, gid: str):
    """Status of the replication group, None once it is not found."""
    try:
        groups = ec.describe_replication_groups(ReplicationGroupId=gid)["ReplicationGroups"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ReplicationGroupNotFoundFault":
            return None
        raise
    return groups[0]["Status"]


def _await(ctx, read, stop, label: str):
    """Re-read until ``stop(value)``, bounded by the run's remaining time."""
    left = ctx.time_left()
    limit = 1200.0 if left is None else max(10.0, min(1200.0, left - 60.0))
    end = time.monotonic() + limit
    pause = 2.0
    value = read()
    while not stop(value):
        if time.monotonic() > end:
            raise AssertionError(f"{label}: last read {value!r} after {limit:.0f}s")
        time.sleep(pause)
        pause = min(pause * 1.5, 30.0)
        value = read()
    return value


def _remove_group(ctx, ec, gid: str) -> None:
    """Wait for the group to settle, delete it, and wait until it is not found."""
    status = _await(ctx, lambda: _group_status(ec, gid),
                    lambda s: s not in ("creating", "modifying", "snapshotting"), "group settling")
    if status not in (None, "deleting"):
        try:
            ec.delete_replication_group(ReplicationGroupId=gid)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ReplicationGroupNotFoundFault":
                raise
    _await(ctx, lambda: _group_status(ec, gid), lambda s: s is None, "group deletion")


def _remove_subnet_group(ec, name: str) -> None:
    try:
        ec.delete_cache_subnet_group(CacheSubnetGroupName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "CacheSubnetGroupNotFoundFault":
            raise


def _listed(ec, size: int) -> list:
    """Every group a MaxRecords=``size`` listing returns, following its Marker."""
    seen, marker = [], None
    for _ in range(_PAGES):
        kwargs = {"MaxRecords": size}
        if marker:
            kwargs["Marker"] = marker
        answer = ec.describe_replication_groups(**kwargs)
        page = answer["ReplicationGroups"]
        assert len(page) <= size, f"MaxRecords={size} answered a page of {len(page)} groups"
        seen.extend(page)
        marker = answer.get("Marker")
        if not marker:
            return seen
    raise AssertionError(f"MaxRecords={size} still offered a Marker after {_PAGES} pages")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Replication group and global datastore listings refuse MaxRecords 19 and 101 naming 20..100;
    DescribeReplicationGroups lists a new group once at 20 and 100, returns only groups beyond an
    identifier-form Marker and refuses a Marker breaking the identifier rules."""
    ec = ctx.client("elasticache")
    listings = {
        "DescribeReplicationGroups": ec.describe_replication_groups,
        "DescribeGlobalReplicationGroups": ec.describe_global_replication_groups,
    }
    for op, call in listings.items():
        for size in (19, 101):
            got = _refusal(lambda c=call, s=size: c(MaxRecords=s))
            assert got == ("InvalidParameterValue", _RANGE, 400), (
                f"{op} MaxRecords={size} answered {got!r}"
            )
    # The global datastore listing answers both accepted bounds with its list.
    for size in (20, 100):
        answer = ec.describe_global_replication_groups(MaxRecords=size)
        assert isinstance(answer.get("GlobalReplicationGroups"), list), (
            f"DescribeGlobalReplicationGroups MaxRecords={size} answered keys {sorted(answer)!r}"
        )

    suffix = "".join(ch for ch in ctx.unique_name("m").lower() if ch.isalnum())
    got = _refusal(lambda: ec.describe_replication_groups(
        MaxRecords=20, Marker=f"sim2real--mark-{suffix}"))
    assert got == ("InvalidParameterValue", _MARKER, 400), f"a doubled-hyphen Marker answered {got!r}"

    subnet_group = ctx.unique_name("sim2real-rgls-sn-").lower()
    ec.create_cache_subnet_group(
        CacheSubnetGroupName=subnet_group,
        CacheSubnetGroupDescription="sim2real listing page bounds",
        SubnetIds=ctx.network().subnet_ids[:2],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _remove_subnet_group(ec, subnet_group))

    gid = ctx.unique_name("sim2real-rgls-").lower()
    assert len(gid) <= 40, f"the group id is {len(gid)} characters, the limit is 40"
    ec.create_replication_group(
        ReplicationGroupId=gid,
        ReplicationGroupDescription="sim2real listing page bounds",
        Engine="valkey",
        CacheNodeType="cache.t4g.micro",
        NumCacheClusters=1,
        TransitEncryptionEnabled=False,
        CacheSubnetGroupName=subnet_group,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _remove_group(ctx, ec, gid), holds_earlier=True)

    # Legal neighbours of the refused sizes: each bound lists the new group exactly once.
    for size in (20, 100):
        mine = [g for g in _listed(ec, size) if g.get("ReplicationGroupId") == gid]
        assert len(mine) == 1, f"MaxRecords={size} listed the new group {len(mine)} time(s)"

    # A Marker is a position in group-id order and is exclusive: an id-form prefix of the new
    # group's id puts it first on the page, and its own id leaves it out.
    before = gid[:-1].rstrip("-")
    page = ec.describe_replication_groups(MaxRecords=20, Marker=before)["ReplicationGroups"]
    first = page[0].get("ReplicationGroupId") if page else None
    assert first == gid, (
        f"a Marker just before the new group answered {len(page)} groups without it first"
    )
    after = {g.get("ReplicationGroupId") for g in ec.describe_replication_groups(
        MaxRecords=20, Marker=gid)["ReplicationGroups"]}
    assert gid not in after, (
        "a Marker equal to the new group's id still listed that group"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
