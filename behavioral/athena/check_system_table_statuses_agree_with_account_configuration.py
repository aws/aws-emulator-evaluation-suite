"""system-table-statuses-agree-with-account-configuration."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "system-table-statuses-agree-with-account-configuration"
GROUP = "system-tables"
SERVICES = ["athena"]


def _statuses(athena, **kwargs) -> list[tuple[str, bool]]:
    """Every (TableName, Enabled) pair across all pages of ListSystemTableStatuses."""
    out: list[tuple[str, bool]] = []
    pages = athena.get_paginator("list_system_table_statuses").paginate(**kwargs)
    for page in pages:
        items = page["Items"]
        size = kwargs.get("PaginationConfig", {}).get("PageSize")
        if size is not None:
            assert len(items) <= size, f"a page of size {size} held {len(items)} items: {items!r}"
        out.extend((i["TableName"], i["Enabled"]) for i in items)
    return out


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """With no system table configuration (GetSystemTableConfiguration ALL answers
    ResourceNotFoundException), ListSystemTableStatuses names each system table once, as
    disabled, and pages of one item add up to the same list.

    Reference: https://docs.aws.amazon.com/athena/latest/ug/athena-system-tables.html
    """
    athena = ctx.client("athena")

    try:
        config = athena.get_system_table_configuration(TableName="ALL")
    except ClientError as exc:
        err = exc.response["Error"]
        got = (err["Code"], err.get("Message"))
    else:
        raise AssertionError(f"expected no system table configuration, got {config!r}")
    assert got == ("ResourceNotFoundException", "No configuration exists for table type ALL."), (
        f"the configuration read gave {got!r}"
    )

    whole = _statuses(athena)
    assert whole, "ListSystemTableStatuses returned no system table at all"
    names = [name for name, _ in whole]
    assert len(set(names)) == len(names), f"a system table is listed more than once: {names!r}"
    for name in names:
        assert re.fullmatch(r"[A-Z][A-Z0-9_]*", name), f"table name {name!r} is not a type token"
    assert all(enabled is False for _, enabled in whole), (
        f"no configuration exists, yet a table is listed as enabled: {whole!r}"
    )

    paged = _statuses(athena, PaginationConfig={"PageSize": 1})
    assert sorted(paged) == sorted(whole), (
        f"pages of one item gave {paged!r}, the unpaged list gave {whole!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
