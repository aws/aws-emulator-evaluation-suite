"""stop-migration-on-idle-serverless-cache-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "stop-migration-on-idle-serverless-cache-rejected"
GROUP = "negative-classes"
SERVICES = ["elasticache"]


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a call that succeeds raises instead."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _budget(ctx, floor_s: float) -> float:
    left = ctx.time_left()
    return floor_s if left is None else max(floor_s, left - 60.0)


def _cache(ec, name: str) -> dict:
    found = ec.describe_serverless_caches(ServerlessCacheName=name)["ServerlessCaches"]
    assert len(found) == 1, f"describing {name!r} returned {len(found)} caches"
    return found[0]


def _until_available(ctx, ec, name: str) -> dict:
    deadline = time.monotonic() + _budget(ctx, 120.0)
    while True:
        cache = _cache(ec, name)
        if cache["Status"] == "available":
            return cache
        assert cache["Status"] != "create-failed", f"cache {name!r} failed to create: {cache!r}"
        if time.monotonic() > deadline:
            raise AssertionError(f"cache {name!r} still {cache['Status']!r} at its deadline")
        time.sleep(2)


def _until_gone(ctx, ec, name: str) -> None:
    deadline = time.monotonic() + _budget(ctx, 120.0)
    while True:
        try:
            ec.describe_serverless_caches(ServerlessCacheName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ServerlessCacheNotFoundFault":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"cache {name!r} was still listed at its deletion deadline")
        time.sleep(2)


def _drop_cache(ctx, ec, name: str) -> None:
    """Delete the cache once it leaves a transitional state, then wait until it is gone."""
    deadline = time.monotonic() + _budget(ctx, 120.0)
    attempts = 0
    while True:
        attempts += 1
        try:
            ec.delete_serverless_cache(ServerlessCacheName=name)
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ServerlessCacheNotFoundFault":
                return
            if code != "InvalidServerlessCacheStateFault" or attempts >= 10:
                raise
            if time.monotonic() > deadline:
                raise
        time.sleep(min(30.0, 2.0 * attempts))
    _until_gone(ctx, ec, name)


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """StopMigration on an available serverless cache that no migration targets is refused with
    ServerlessCacheNotUnderMigrationFault, leaves the cache available, modifiable and with no
    migration, and once the cache is deleted the same call answers ServerlessCacheNotFoundFault.

    Reference: https://docs.aws.amazon.com/AmazonElastiCache/latest/dg/migration-to-serverless-troubleshooting.html
    Reference: https://docs.aws.amazon.com/AmazonElastiCache/latest/APIReference/API_StopMigration.html
    """
    ec = ctx.client("elasticache")
    subnets = ctx.network(private=True).private_subnet_ids[:3]
    assert len(subnets) >= 2, f"the private tier offered {len(subnets)} subnets"
    name = ctx.unique_name("sim2real-ec-idle-")

    created = ec.create_serverless_cache(
        ServerlessCacheName=name,
        Engine="valkey",
        Description="cache with no migration",
        SubnetIds=subnets,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda n=name: _drop_cache(ctx, ec, n))
    assert created["ServerlessCache"]["ServerlessCacheName"] == name, created
    before = _until_available(ctx, ec, name)
    assert "Migration" not in before, f"a new cache already reports a migration: {before['Migration']!r}"

    refused = _refusal(lambda: ec.stop_migration(ServerlessCacheName=name))
    assert refused == (
        "ServerlessCacheNotUnderMigrationFault",
        "Serverless cache not under migration.",
    ), f"StopMigration on an idle cache answered {refused!r}"

    after = _cache(ec, name)
    assert after["Status"] == "available", f"the refused stop moved the cache to {after['Status']!r}"
    assert "Migration" not in after, f"the refused stop left a migration: {after['Migration']!r}"

    # Positive control: the cache itself still accepts a change, read back independently.
    ec.modify_serverless_cache(ServerlessCacheName=name, Description="still modifiable")
    changed = _until_available(ctx, ec, name)
    assert changed["Description"] == "still modifiable", (
        f"the description read back as {changed['Description']!r}"
    )

    ec.delete_serverless_cache(ServerlessCacheName=name)
    _until_gone(ctx, ec, name)
    gone = _refusal(lambda: ec.stop_migration(ServerlessCacheName=name))
    assert gone == (
        "ServerlessCacheNotFoundFault",
        f"Serverless cache with name {name} not found.",
    ), f"StopMigration on the deleted cache answered {gone!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
