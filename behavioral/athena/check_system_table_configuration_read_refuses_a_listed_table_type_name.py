"""system-table-configuration-read-refuses-a-listed-table-type-name."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "system-table-configuration-read-refuses-a-listed-table-type-name"
GROUP = "system-tables"
SERVICES = ["athena"]

_ENUM_REFUSAL = (
    "InvalidRequestException",
    "1 validation error detected: Value at 'tableName' failed to satisfy constraint: "
    "Member must satisfy enum value set: [ALL]",
)


def _refusal(fn) -> tuple[str, str]:
    """(Error.Code, Error.Message) of the ClientError ``fn`` raises; a success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"expected the configuration read to be refused, got {result!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """GetSystemTableConfiguration accepts only TableName ALL: the table name that
    ListSystemTableStatuses itself reports, and a lowercase all, are refused as outside the enum.

    Reference: https://docs.aws.amazon.com/athena/latest/ug/athena-system-tables.html
    """
    athena = ctx.client("athena")

    listed = [
        item["TableName"]
        for page in athena.get_paginator("list_system_table_statuses").paginate()
        for item in page["Items"]
    ]
    assert listed, "ListSystemTableStatuses returned no system table at all"

    # Control: ALL passes validation and answers that no configuration exists.
    try:
        config = athena.get_system_table_configuration(TableName="ALL")
    except ClientError as exc:
        err = exc.response["Error"]
        got = (err["Code"], err.get("Message"))
    else:
        raise AssertionError(f"expected no system table configuration, got {config!r}")
    assert got == ("ResourceNotFoundException", "No configuration exists for table type ALL."), (
        f"TableName ALL was not accepted: {got!r}"
    )

    for name in listed:
        assert name != "ALL", f"the status list names ALL as a table: {listed!r}"
        got = _refusal(lambda name=name: athena.get_system_table_configuration(TableName=name))
        assert got == _ENUM_REFUSAL, f"the listed table name {name!r} as TableName gave {got!r}"

    got = _refusal(lambda: athena.get_system_table_configuration(TableName="all"))
    assert got == _ENUM_REFUSAL, f"a lowercase all as TableName gave {got!r}"

    after = [
        item["TableName"]
        for page in athena.get_paginator("list_system_table_statuses").paginate()
        for item in page["Items"]
    ]
    assert sorted(after) == sorted(listed), f"the status list changed from {listed!r} to {after!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
