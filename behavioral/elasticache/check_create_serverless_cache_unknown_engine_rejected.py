"""create-serverless-cache-unknown-engine-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-serverless-cache-unknown-engine-rejected"
GROUP = "serverless-engine"
SERVICES = ["elasticache"]

_MAX_POLL_S = 10


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a call that succeeds raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _cap(ctx, wanted: float) -> float:
    left = ctx.time_left()
    return wanted if left is None else max(5.0, min(wanted, left - 60.0))


def _cache_or_none(ec, name: str) -> dict | None:
    try:
        return ec.describe_serverless_caches(ServerlessCacheName=name)["ServerlessCaches"][0]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ServerlessCacheNotFoundFault":
            return None
        raise


def _await_available(ctx, ec, name: str) -> dict:
    deadline = time.monotonic() + _cap(ctx, 1200.0)
    delay = 2.0
    while True:
        cache = _cache_or_none(ec, name)
        seen = None if cache is None else cache["Status"]
        if seen == "available":
            return cache
        if seen == "create-failed" or time.monotonic() > deadline:
            raise AssertionError(f"serverless cache never became available; last status {seen!r}")
        time.sleep(delay)
        delay = min(delay * 2, _MAX_POLL_S)


def _remove_cache(ctx, ec, name: str) -> None:
    """Delete the cache once it is deletable, then wait until a read reports it gone."""
    deadline = time.monotonic() + _cap(ctx, 1200.0)
    delay = 2.0
    asked = False
    while True:
        cache = _cache_or_none(ec, name)
        if cache is None:
            return
        if not asked and cache["Status"] in ("available", "create-failed"):
            ec.delete_serverless_cache(ServerlessCacheName=name)
            asked = True
        if time.monotonic() > deadline:
            raise AssertionError(f"serverless cache still present, status {cache['Status']!r}")
        time.sleep(delay)
        delay = min(delay * 2, _MAX_POLL_S)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A serverless cache refuses an engine ElastiCache does not offer and keeps nothing under the
    name, while the same request naming memcached creates a memcached serverless cache.
    """
    ec = ctx.client("elasticache")
    net = ctx.network()
    name = ctx.unique_name("sim2real-sleng-")

    def request(engine: str) -> dict:
        return dict(
            Engine=engine,
            SubnetIds=net.subnet_ids[:2],
            SecurityGroupIds=[net.security_group_id],
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        )

    ctx.on_cleanup(lambda: _remove_cache(ctx, ec, name))
    got = _refusal(lambda: ec.create_serverless_cache(ServerlessCacheName=name, **request("mysql")))
    assert got == (
        "InvalidParameterValue",
        "Specified engine does not support serverless cache.",
    ), f"unknown-engine serverless cache refusal was {got!r}"

    absent = _refusal(lambda: ec.describe_serverless_caches(ServerlessCacheName=name))
    assert absent == (
        "ServerlessCacheNotFoundFault",
        f"Serverless cache with name {name} not found.",
    ), f"after the refusal the name read back as {absent!r}"

    created = ec.create_serverless_cache(
        ServerlessCacheName=name, **request("memcached")
    )["ServerlessCache"]
    ctx.on_cleanup(lambda: _remove_cache(ctx, ec, name))
    assert created["ServerlessCacheName"] == name, (
        f"create echoed name {created['ServerlessCacheName']!r}, expected the one sent"
    )
    cache = _await_available(ctx, ec, name)
    assert cache["Engine"] == "memcached", f"the created cache reads engine {cache.get('Engine')!r}"
    assert sorted(cache["SubnetIds"]) == sorted(net.subnet_ids[:2]), (
        f"the cache lists subnets {cache.get('SubnetIds')!r}, not the two it was given"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
