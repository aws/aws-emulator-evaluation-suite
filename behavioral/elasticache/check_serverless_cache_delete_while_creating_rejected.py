"""serverless-cache-delete-while-creating-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "serverless-cache-delete-while-creating-rejected"
GROUP = "lifecycle"
SERVICES = ["elasticache"]


def _cap(ctx, want: float) -> float:
    left = ctx.time_left()
    return want if left is None else max(5.0, min(want, left - 90.0))


def _status(ec, name: str):
    """The cache's Status, or None once DescribeServerlessCaches reports it not found."""
    try:
        return ec.describe_serverless_caches(ServerlessCacheName=name)["ServerlessCaches"][0]["Status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ServerlessCacheNotFoundFault":
            return None
        raise


def _until(read, done, budget_s: float, what: str):
    """Read until ``done(value)``, backing off from 2 s to 20 s; raise at the deadline."""
    deadline = time.monotonic() + budget_s
    delay = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget_s:.0f}s; last read {value!r}")
        time.sleep(delay)
        delay = min(delay * 1.5, 20.0)


def _drop(ctx, ec, name: str) -> None:
    """Wait for the cache to leave creating, delete it, and wait until it is not found."""
    status = _until(lambda: _status(ec, name), lambda s: s != "creating", _cap(ctx, 900.0),
                    "cache out of creating")
    if status not in (None, "deleting"):
        try:
            ec.delete_serverless_cache(ServerlessCacheName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ServerlessCacheNotFoundFault":
                raise
    _until(lambda: _status(ec, name), lambda s: s is None, _cap(ctx, 900.0), "cache gone")


def _refusal(fn):
    """(code, message, HTTP status) of the ClientError ``fn`` raises; a success raises."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message"), exc.response["ResponseMetadata"]["HTTPStatusCode"]
    raise AssertionError(f"expected a refusal, the call returned {result!r}")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DeleteServerlessCache on a cache still creating is refused with InvalidServerlessCacheStateFault
    and the cache goes on to become available; the same delete then succeeds, and the deleted
    name answers ServerlessCacheNotFoundFault."""
    ec = ctx.client("elasticache")
    subnets = ctx.network().subnet_ids[:2]
    assert len(subnets) == 2, f"the run's network offered {len(subnets)} subnet(s), need 2"
    name = ctx.unique_name("sim2real-sldc-").lower()

    made = ec.create_serverless_cache(
        ServerlessCacheName=name,
        Engine="valkey",
        Description="sim2real delete while creating",
        SubnetIds=subnets,
        CacheUsageLimits={
            "DataStorage": {"Maximum": 1, "Unit": "GB"},
            "ECPUPerSecond": {"Maximum": 1000},
        },
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["ServerlessCache"]
    ctx.on_cleanup(lambda n=name: _drop(ctx, ec, n), holds_earlier=True)
    assert made["ServerlessCacheName"] == name, f"create answered name {made['ServerlessCacheName']!r}"
    assert re.fullmatch(
        rf"arn:[^:]+:elasticache:{re.escape(ctx.region)}:{ctx.account}:serverlesscache:{re.escape(name)}",
        made["ARN"],
    ), f"serverless cache ARN has an unexpected shape: {made['ARN']!r}"
    assert made["Status"] == "creating", f"CreateServerlessCache answered Status {made['Status']!r}"

    got = _refusal(lambda: ec.delete_serverless_cache(ServerlessCacheName=name))
    assert got == (
        "InvalidServerlessCacheStateFault",
        "Serverless cache is not in an available state to perform the requested action.",
        400,
    ), (
        f"DeleteServerlessCache on a creating cache answered {got!r}"
    )

    # The refused delete left the cache on its way to available, never into deleting.
    status = _until(lambda: _status(ec, name), lambda s: s != "creating", _cap(ctx, 900.0),
                    "cache out of creating")
    assert status == "available", f"after the refused delete the cache reached {status!r}"

    deleting = ec.delete_serverless_cache(ServerlessCacheName=name)["ServerlessCache"]
    assert deleting["Status"] == "deleting", f"DeleteServerlessCache answered Status {deleting['Status']!r}"
    _until(lambda: _status(ec, name), lambda s: s is None, _cap(ctx, 900.0), "cache gone")

    got = _refusal(lambda: ec.describe_serverless_caches(ServerlessCacheName=name))
    assert got == (
        "ServerlessCacheNotFoundFault", f"Serverless cache with name {name} not found.", 404,
    ), f"the deleted cache answered {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
