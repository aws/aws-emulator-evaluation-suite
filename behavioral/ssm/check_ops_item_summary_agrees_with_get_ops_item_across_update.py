"""ops-item-summary-agrees-with-get-ops-item-across-update."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ops-item-summary-agrees-with-get-ops-item-across-update"
GROUP = "opscenter"
SERVICES = ["ssm"]

# Members both shapes model; the time members a change request alone carries are left out.
_SHARED = (
    "Category", "CreatedBy", "CreatedTime", "LastModifiedBy", "LastModifiedTime",
    "OpsItemId", "OpsItemType", "Priority", "Severity", "Source",
    "Status", "Title",
)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes mean it is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _budget_s(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 20.0))


def _summary(ssm, ops_item_id: str) -> list[dict]:
    pages = ssm.get_paginator("describe_ops_items").paginate(
        OpsItemFilters=[{"Key": "OpsItemId", "Values": [ops_item_id], "Operator": "Equal"}]
    )
    return [s for p in pages for s in p["OpsItemSummaries"] if s["OpsItemId"] == ops_item_id]


def _converged(ctx, ssm, ops_item_id: str, want_modified) -> tuple[dict, dict]:
    """Poll until the summary and GetOpsItem both carry the LastModifiedTime ``want_modified``."""
    deadline = time.monotonic() + _budget_s(ctx, 90.0)
    while True:
        item = ssm.get_ops_item(OpsItemId=ops_item_id)["OpsItem"]
        rows = _summary(ssm, ops_item_id)
        if (len(rows) == 1 and item["LastModifiedTime"] == want_modified
                and rows[0]["LastModifiedTime"] == want_modified):
            return rows[0], item
        assert len(rows) <= 1, f"OpsItemId filter matched {len(rows)} summaries for one item"
        assert time.monotonic() < deadline, (
            f"views never reached LastModifiedTime {want_modified!r}: "
            f"get={item['LastModifiedTime']!r} summaries={[r['LastModifiedTime'] for r in rows]!r}"
        )
        time.sleep(2)


def _compare(row: dict, item: dict, when: str) -> None:
    for member in _SHARED:
        assert member in row and member in item, (
            f"{when}: {member} present in summary={member in row}, in GetOpsItem={member in item}"
        )
        assert row[member] == item[member], (
            f"{when}: DescribeOpsItems {member}={row[member]!r}, GetOpsItem {member}={item[member]!r}"
        )
    searchable = {k: v for k, v in item["OperationalData"].items()
                  if v["Type"] == "SearchableString"}
    assert row["OperationalData"] == searchable, (
        f"{when}: summary OperationalData {row['OperationalData']!r}, expected only the "
        f"SearchableString entries of GetOpsItem: {searchable!r}"
    )


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """For one OpsItem, the DescribeOpsItems summary and GetOpsItem agree on every shared member,
    after creation and after an update; the summary's OperationalData holds only searchable keys.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/OpsCenter-working-with-OpsItems.html
    """
    ssm = ctx.client("ssm")
    title = ctx.unique_name("sim2real-opsitem-")
    source = "sim2real"
    data = {
        "/sim2real/searchable": {"Value": "disk-latency", "Type": "SearchableString"},
        "plainNote": {"Value": "first-pass", "Type": "String"},
    }

    created = ssm.create_ops_item(
        Title=title, Description="Latency on a test volume.", Source=source,
        Category="Performance", Severity="3", Priority=2,
        OperationalData=data, Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ops_item_id = created["OpsItemId"]
    ctx.on_cleanup(_teardown(lambda: ssm.delete_ops_item(OpsItemId=ops_item_id),
                             "OpsItemNotFoundException"))

    first = ssm.get_ops_item(OpsItemId=ops_item_id)["OpsItem"]
    assert (first["Title"], first["Status"], first["Priority"], first["Severity"]) == (
        title, "Open", 2, "3"
    ), f"created OpsItem read back as {first!r}"
    row, item = _converged(ctx, ssm, ops_item_id, first["LastModifiedTime"])
    _compare(row, item, "after create")
    assert item["OperationalData"] == data, (
        f"GetOpsItem OperationalData {item['OperationalData']!r}, expected {data!r}"
    )

    ssm.update_ops_item(
        OpsItemId=ops_item_id, Priority=4, Status="InProgress",
        OperationalData={"plainNote": {"Value": "second-pass", "Type": "String"}},
    )
    deadline = time.monotonic() + _budget_s(ctx, 60.0)
    while True:
        updated = ssm.get_ops_item(OpsItemId=ops_item_id)["OpsItem"]
        if updated["LastModifiedTime"] != first["LastModifiedTime"]:
            break
        assert time.monotonic() < deadline, "GetOpsItem never showed the update"
        time.sleep(2)
    row, item = _converged(ctx, ssm, ops_item_id, updated["LastModifiedTime"])
    _compare(row, item, "after update")
    assert (item["Priority"], item["Status"]) == (4, "InProgress"), (
        f"updated OpsItem has Priority={item['Priority']!r} Status={item['Status']!r}"
    )
    merged = dict(data, plainNote={"Value": "second-pass", "Type": "String"})
    assert item["OperationalData"] == merged, (
        f"OperationalData after a one-key update was {item['OperationalData']!r}, "
        f"expected the other key kept and the updated one replaced: {merged!r}"
    )
    assert item["CreatedTime"] == first["CreatedTime"], (
        f"CreatedTime moved from {first['CreatedTime']!r} to {item['CreatedTime']!r} on update"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
