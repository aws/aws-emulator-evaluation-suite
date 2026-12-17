"""serverless-cache-listing-unissued-token-and-small-page-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "serverless-cache-listing-unissued-token-and-small-page-rejected"
GROUP = "pagination"
SERVICES = ["elasticache"]

_RANGE = "Invalid value for max records. Must be between 20 and 100"
_TOKEN = (
    "Next Token specified is not a valid identifier. Identifiers must begin with a letter; must"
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


def _state(ec, name: str):
    """Status of the named cache, None when the service no longer knows it."""
    try:
        found = ec.describe_serverless_caches(ServerlessCacheName=name)["ServerlessCaches"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ServerlessCacheNotFoundFault":
            return None
        raise
    return found[0]["Status"]


def _poll(ctx, ec, name: str, stop, label: str):
    """Poll the cache's status until ``stop(status)``, within the run's remaining time."""
    left = ctx.time_left()
    limit = 900.0 if left is None else max(10.0, min(900.0, left - 60.0))
    end = time.monotonic() + limit
    pause = 2.0
    status = _state(ec, name)
    while not stop(status):
        if time.monotonic() > end:
            raise AssertionError(f"{label}: still {status!r} after {limit:.0f}s")
        time.sleep(pause)
        pause = min(pause * 1.5, 25.0)
        status = _state(ec, name)
    return status


def _teardown(ctx, ec, name: str) -> None:
    """Let the cache finish creating, delete it, and wait until it is not found."""
    status = _poll(ctx, ec, name, lambda s: s != "creating", "leaving creating")
    if status is not None and status != "deleting":
        try:
            ec.delete_serverless_cache(ServerlessCacheName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ServerlessCacheNotFoundFault":
                raise
    _poll(ctx, ec, name, lambda s: s is None, "deletion")


def _walk(ec, size: int) -> list:
    """Every cache a MaxResults=``size`` listing returns, following its NextToken."""
    seen, token = [], None
    for _ in range(_PAGES):
        kwargs = {"MaxResults": size}
        if token:
            kwargs["NextToken"] = token
        answer = ec.describe_serverless_caches(**kwargs)
        page = answer["ServerlessCaches"]
        assert len(page) <= size, f"MaxResults={size} answered a page of {len(page)} caches"
        seen.extend(page)
        token = answer.get("NextToken")
        if not token:
            return seen
    raise AssertionError(f"MaxResults={size} still offered a NextToken after {_PAGES} pages")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DescribeServerlessCaches refuses MaxResults 19 and 101 with InvalidParameterValue naming the
    20..100 range and refuses a NextToken it never issued, while MaxResults 20 and 100 each list
    a serverless cache just created exactly once, in pages no larger than asked."""
    ec = ctx.client("elasticache")
    suffix = "".join(ch for ch in ctx.unique_name("t").lower() if ch.isalnum())
    for size in (19, 101):
        got = _refusal(lambda s=size: ec.describe_serverless_caches(MaxResults=s))
        assert got == ("InvalidParameterValue", _RANGE, 400), f"MaxResults={size} answered {got!r}"

    # A token of identifier form and one with a doubled hyphen are refused alike: only a
    # token the service issued is accepted.
    for value in (f"sim2real-unissued-{suffix}", f"sim2real--unissued-{suffix}"):
        got = _refusal(lambda v=value: ec.describe_serverless_caches(MaxResults=20, NextToken=v))
        assert got == ("InvalidParameterValue", _TOKEN, 400), f"an unissued NextToken answered {got!r}"

    subnets = ctx.network().subnet_ids[:2]
    assert len(subnets) == 2, f"the run's network offered {len(subnets)} subnet(s), need 2"
    name = ctx.unique_name("sim2real-sllt-").lower()
    made = ec.create_serverless_cache(
        ServerlessCacheName=name,
        Engine="valkey",
        Description="sim2real listing page bounds",
        SubnetIds=subnets,
        CacheUsageLimits={
            "DataStorage": {"Maximum": 1, "Unit": "GB"},
            "ECPUPerSecond": {"Maximum": 1000},
        },
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["ServerlessCache"]
    ctx.on_cleanup(lambda: _teardown(ctx, ec, name), holds_earlier=True)

    # Legal neighbours of the refused sizes: each bound lists the new cache once, with its ARN.
    for size in (20, 100):
        mine = [c for c in _walk(ec, size) if c.get("ServerlessCacheName") == name]
        assert len(mine) == 1, f"MaxResults={size} listed the new cache {len(mine)} time(s)"
        assert mine[0].get("ARN") == made["ARN"], (
            f"MaxResults={size} listed the new cache with a different ARN"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
