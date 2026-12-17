"""dedicated-ip-pool-name-outside-lowercase-charset-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "dedicated-ip-pool-name-outside-lowercase-charset-rejected"
GROUP = "dedicated-ips"
SERVICES = ["sesv2"]

_CHARSET_RULE = (
    "Pool names can contain lowercase letters, numbers, underscores (_) and hyphens (-). "
    "They can contain up to 64 characters."
)


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success is itself a failure."""
    try:
        out = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {out!r}")


def _drop_pool(ses, name: str):
    def undo() -> None:
        try:
            ses.delete_dedicated_ip_pool(PoolName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFoundException":
                raise
    return undo


def _pool_names(ses) -> set[str]:
    seen: set[str] = set()
    token = None
    for _ in range(40):
        page = ses.list_dedicated_ip_pools(**({"NextToken": token} if token else {}))
        seen.update(page["DedicatedIpPools"])
        token = page.get("NextToken")
        if not token:
            return seen
    raise AssertionError("ListDedicatedIpPools did not finish paging within 40 pages")


def _listing_with(ses, wanted: set[str], left) -> set[str]:
    """Poll the pool listing until every name in ``wanted`` appears in it."""
    budget_s = 60.0 if left is None else max(5.0, min(60.0, left - 60.0))
    deadline = time.monotonic() + budget_s
    while True:
        seen = _pool_names(ses)
        if wanted <= seen:
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"{sorted(wanted - seen)!r} still unlisted after {budget_s}s")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A pool name with an uppercase letter or a dot is refused with BadRequestException, while its
    all-lowercase and underscore neighbours are created; no refused name becomes a pool.
    """
    ses = ctx.client("sesv2")
    stem = ctx.unique_name("sim2real-chars-")
    lower_ok = stem + "-mixed"
    upper_bad = stem + "-Mixed"
    underscore_ok = stem + "_sep"
    dot_bad = stem + ".sep"
    marker = [{"Key": "sim2real", "Value": CHECK}]

    for good in (lower_ok, underscore_ok):
        ses.create_dedicated_ip_pool(PoolName=good, ScalingMode="STANDARD", Tags=marker)
        ctx.on_cleanup(_drop_pool(ses, good))
        read = ses.get_dedicated_ip_pool(PoolName=good)["DedicatedIpPool"]
        assert read.get("PoolName") == good, f"pool {good!r} read back as {read.get('PoolName')!r}"

    for bad in (upper_bad, dot_bad):
        def attempt(name=bad):
            out = ses.create_dedicated_ip_pool(PoolName=name, ScalingMode="STANDARD", Tags=marker)
            ctx.on_cleanup(_drop_pool(ses, name))
            return out

        answer = _refusal(attempt)
        assert answer == ("BadRequestException", _CHARSET_RULE), (
            f"pool name {bad!r} answered {answer!r}, expected BadRequestException {_CHARSET_RULE!r}"
        )

    seen = _listing_with(ses, {lower_ok, underscore_ok}, ctx.time_left())
    leaked = sorted({upper_bad, dot_bad} & seen)
    assert leaked == [], f"refused names surfaced as pools: {leaked!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
