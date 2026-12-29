"""list-regions-status-filter-case-sensitive-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-regions-status-filter-case-sensitive-rejected"
GROUP = "validation"
SERVICES = ["account"]

_ALLOWED = '["ENABLED","ENABLING","DISABLING","DISABLED","ENABLED_BY_DEFAULT"]'


def _not_in_enum(value: str) -> str:
    return f'[instance value ("{value}") not found in enum (possible values: {_ALLOWED})]'


def _refusal(fn) -> tuple[int, str, str]:
    """HTTP status, Error.Code and Error.Message of a refused call; a success raises."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return exc.response["ResponseMetadata"]["HTTPStatusCode"], err["Code"], err["Message"]
    raise AssertionError(f"expected ListRegions to refuse the filter, it answered {result!r}")


def _listed(account, statuses: list[str]) -> list[dict]:
    pages = account.get_paginator("list_regions").paginate(RegionOptStatusContains=statuses)
    return [r for page in pages for r in page["Regions"]]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListRegions matches RegionOptStatusContains values case-sensitively: a lower- or mixed-case
    status is refused with ValidationException, alone or beside a valid one, naming that value.
    """
    account = ctx.client("account")
    usable = ["ENABLED", "ENABLED_BY_DEFAULT"]

    before = _listed(account, usable)
    names = {r["RegionName"] for r in before}
    assert ctx.region in names, (
        f"the Region this check runs in, {ctx.region!r}, is missing from the enabled listing {sorted(names)!r}"
    )

    for statuses, bad in (
        (["enabled_by_default"], "enabled_by_default"),
        (["ENABLED", "Enabled_By_Default"], "Enabled_By_Default"),
    ):
        status, code, message = _refusal(
            lambda s=statuses: account.list_regions(RegionOptStatusContains=s)
        )
        assert status == 400, f"filter {statuses!r} was refused with HTTP {status}, expected 400"
        assert code == "ValidationException", f"filter {statuses!r} was refused with {code!r}"
        assert message == _not_in_enum(bad), f"filter {statuses!r} was refused with {message!r}"

    after = _listed(account, usable)
    after_names = {r["RegionName"] for r in after}
    assert ctx.region in after_names, (
        f"after the refusals the upper-case filter no longer lists {ctx.region!r}: {sorted(after_names)!r}"
    )
    wrong = sorted(r["RegionName"] for r in after if r["RegionOptStatus"] not in usable)
    assert not wrong, f"the upper-case filter returned Regions outside {usable!r}: {wrong!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
