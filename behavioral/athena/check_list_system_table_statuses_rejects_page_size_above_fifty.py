"""list-system-table-statuses-rejects-page-size-above-fifty."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-system-table-statuses-rejects-page-size-above-fifty"
GROUP = "system-tables"
SERVICES = ["athena"]


def _refusal(fn) -> tuple[str, str]:
    """(Error.Code, Error.Message) of the ClientError ``fn`` raises; a success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"expected the listing to be refused, got {result!r}")


def _pairs(items) -> list[tuple[str, bool]]:
    return sorted((i["TableName"], i["Enabled"]) for i in items)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListSystemTableStatuses takes MaxResults up to 50: a page of 50 lists the same tables
    as the default request, and 51 is refused naming maxResults and its bound, leaving the
    listing unchanged.
    """
    athena = ctx.client("athena")

    default = athena.list_system_table_statuses()
    assert default["Items"], "ListSystemTableStatuses returned no system table at all"

    at_limit = athena.list_system_table_statuses(MaxResults=50)
    assert _pairs(at_limit["Items"]) == _pairs(default["Items"]), (
        f"MaxResults 50 listed {at_limit['Items']!r}, the default listed {default['Items']!r}"
    )
    assert "NextToken" not in at_limit, f"a page of 50 kept a NextToken: {at_limit!r}"

    got = _refusal(lambda: athena.list_system_table_statuses(MaxResults=51))
    assert got == (
        "InvalidRequestException",
        "1 validation error detected: Value at 'maxResults' failed to satisfy constraint: "
        "Member must have value less than or equal to 50",
    ), f"MaxResults 51 gave {got!r}"

    after = athena.list_system_table_statuses()
    assert _pairs(after["Items"]) == _pairs(default["Items"]), (
        f"after the refusal the listing was {after['Items']!r}, before it {default['Items']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
