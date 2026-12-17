"""dedicated-ip-pool-standard-create-reads-back-each-member."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "dedicated-ip-pool-standard-create-reads-back-each-member"
GROUP = "dedicated-ips"
SERVICES = ["sesv2"]

_PAGE_CAP = 40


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


def _listed_pools(ses) -> set[str]:
    names: set[str] = set()
    token = None
    for _ in range(_PAGE_CAP):
        kwargs = {"PageSize": 100}
        if token:
            kwargs["NextToken"] = token
        page = ses.list_dedicated_ip_pools(**kwargs)
        names.update(page["DedicatedIpPools"])
        token = page.get("NextToken")
        if not token:
            return names
    raise AssertionError(f"ListDedicatedIpPools still paging after {_PAGE_CAP} pages")


def _until_listed(ses, name: str, want: bool, budget_s: float) -> None:
    deadline = time.monotonic() + budget_s
    while True:
        if (name in _listed_pools(ses)) == want:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"pool {name!r} listed={not want} after {budget_s}s, wanted listed={want}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A pool created with ScalingMode STANDARD reads back that name, mode and tags, and holds no IPs.

    Reference: https://docs.aws.amazon.com/ses/latest/dg/dedicated-ip-pools.html
    """
    ses = ctx.client("sesv2")
    pool = ctx.unique_name("sim2real-stdpool-")
    left = ctx.time_left()
    wait_s = 60.0 if left is None else max(5.0, min(60.0, left - 60.0))

    before = _refusal(lambda: ses.get_dedicated_ips(PoolName=pool))
    assert before == ("NotFoundException", f"Dedicated pool <{pool}> not found."), (
        f"GetDedicatedIps on a pool not yet created answered {before!r}"
    )

    given_tags = [{"Key": "sim2real", "Value": CHECK}, {"Key": "stream", "Value": "transactional"}]
    ses.create_dedicated_ip_pool(PoolName=pool, ScalingMode="STANDARD", Tags=given_tags)
    ctx.on_cleanup(_drop_pool(ses, pool))

    got = ses.get_dedicated_ip_pool(PoolName=pool)["DedicatedIpPool"]
    assert got.get("PoolName") == pool, f"PoolName read back as {got.get('PoolName')!r}, sent {pool!r}"
    assert got.get("ScalingMode") == "STANDARD", (
        f"ScalingMode read back as {got.get('ScalingMode')!r}, sent 'STANDARD'"
    )

    arn = f"arn:{ses.meta.partition}:ses:{ctx.region}:{ctx.account}:dedicated-ip-pool/{pool}"
    read_tags = ses.list_tags_for_resource(ResourceArn=arn)["Tags"]
    assert sorted(read_tags, key=lambda t: t["Key"]) == sorted(given_tags, key=lambda t: t["Key"]), (
        f"tags read back as {read_tags!r}, created with {given_tags!r}"
    )

    ips = ses.get_dedicated_ips(PoolName=pool)
    assert ips.get("DedicatedIps") == [], (
        f"a new STANDARD pool must hold no dedicated IPs, GetDedicatedIps returned {ips.get('DedicatedIps')!r}"
    )

    _until_listed(ses, pool, True, wait_s)

    ses.delete_dedicated_ip_pool(PoolName=pool)
    gone = _refusal(lambda: ses.get_dedicated_ip_pool(PoolName=pool))
    assert gone == ("NotFoundException", f"The requested pool <{pool}> does not exist."), (
        f"GetDedicatedIpPool after delete answered {gone!r}"
    )
    gone_ips = _refusal(lambda: ses.get_dedicated_ips(PoolName=pool))
    assert gone_ips == ("NotFoundException", f"Dedicated pool <{pool}> not found."), (
        f"GetDedicatedIps after delete answered {gone_ips!r}"
    )
    _until_listed(ses, pool, False, wait_s)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
