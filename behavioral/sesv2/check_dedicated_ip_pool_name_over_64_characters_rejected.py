"""dedicated-ip-pool-name-over-64-characters-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "dedicated-ip-pool-name-over-64-characters-rejected"
GROUP = "dedicated-ips"
SERVICES = ["sesv2"]

_NAME_RULE = (
    "Pool names can contain lowercase letters, numbers, underscores (_) and hyphens (-). "
    "They can contain up to 64 characters."
)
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
        page = ses.list_dedicated_ip_pools(**({"NextToken": token} if token else {}))
        names.update(page["DedicatedIpPools"])
        token = page.get("NextToken")
        if not token:
            return names
    raise AssertionError(f"ListDedicatedIpPools still paging after {_PAGE_CAP} pages")


def _until_listed(ses, name: str, left) -> set[str]:
    """The pool listing once it holds ``name``."""
    budget_s = 60.0 if left is None else max(5.0, min(60.0, left - 60.0))
    deadline = time.monotonic() + budget_s
    while True:
        names = _listed_pools(ses)
        if name in names:
            return names
        if time.monotonic() > deadline:
            raise AssertionError(f"pool {name!r} not listed by ListDedicatedIpPools after {budget_s}s")
        time.sleep(2)


def _padded(stem: str, size: int) -> str:
    return stem + "0" * (size - len(stem))


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateDedicatedIpPool accepts a 64-character pool name and refuses 65 with BadRequestException,
    creating no pool under the longer name.
    """
    ses = ctx.client("sesv2")
    stem = ctx.unique_name("sim2real-len-")
    at_limit = _padded(stem + "a", 64)
    over_limit = _padded(stem + "b", 65)
    assert (len(at_limit), len(over_limit)) == (64, 65), (
        f"name lengths built as {len(at_limit)} and {len(over_limit)}"
    )
    marker = [{"Key": "sim2real", "Value": CHECK}]

    ses.create_dedicated_ip_pool(PoolName=at_limit, ScalingMode="STANDARD", Tags=marker)
    ctx.on_cleanup(_drop_pool(ses, at_limit))
    got = ses.get_dedicated_ip_pool(PoolName=at_limit)["DedicatedIpPool"]
    assert got.get("PoolName") == at_limit, (
        f"the 64-character pool read back as {got.get('PoolName')!r}"
    )

    def attempt():
        out = ses.create_dedicated_ip_pool(PoolName=over_limit, ScalingMode="STANDARD", Tags=marker)
        ctx.on_cleanup(_drop_pool(ses, over_limit))
        return out

    code_msg = _refusal(attempt)
    assert code_msg == ("BadRequestException", _NAME_RULE), (
        f"a 65-character pool name answered {code_msg!r}, expected BadRequestException {_NAME_RULE!r}"
    )

    names = _until_listed(ses, at_limit, ctx.time_left())
    assert over_limit not in names, "the refused 65-character name was listed as a pool"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
