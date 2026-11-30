"""get-ops-item-returns-every-member-create-ops-item-set."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-ops-item-returns-every-member-create-ops-item-set"
GROUP = "representation"
SERVICES = ["ssm"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _open_item(ssm, ctx, title: str, source: str, **extra) -> str:
    """Create a tagged OpsItem and register its delete; return its id."""
    item_id = ssm.create_ops_item(
        Title=title,
        Source=source,
        Description=f"Runbook drift report for {title}",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
        **extra,
    )["OpsItemId"]
    ctx.on_cleanup(
        _teardown(lambda i=item_id: ssm.delete_ops_item(OpsItemId=i), "OpsItemNotFoundException")
    )
    return item_id


def _get_item(ssm, item_id: str) -> dict:
    """GetOpsItem, retried briefly while a freshly created item is not yet readable."""
    for attempt in range(8):
        try:
            return ssm.get_ops_item(OpsItemId=item_id)["OpsItem"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "OpsItemNotFoundException" or attempt == 7:
                raise
        time.sleep(min(2.0, 0.5 * 2**attempt))
    raise AssertionError("unreachable")


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """GetOpsItem returns every OpsItem member CreateOpsItem was given, each with its given value,
    so an OpsItem read back is the one that was filed, related items and operational data included.
    """
    ssm = ctx.client("ssm")

    anchor_title = ctx.unique_name("sim2real-anchor-")
    anchor_id = _open_item(ssm, ctx, anchor_title, ctx.unique_name("sim2real-src-"))

    op_data = {
        "ticketRef": {"Value": "queue depth above 4000 for 15 minutes", "Type": "SearchableString"},
        "runbookHint": {"Value": "drain the consumer group, then scale out", "Type": "String"},
    }
    title = ctx.unique_name("sim2real-filed-")
    sent = {
        "Category": "Performance",
        "Severity": "2",
        "Priority": 4,
        "OperationalData": op_data,
        "RelatedOpsItems": [{"OpsItemId": anchor_id}],
    }
    source = ctx.unique_name("sim2real-src-")
    item_id = _open_item(ssm, ctx, title, source, **sent)

    got = _get_item(ssm, item_id)
    assert got["OpsItemId"] == item_id, f"GetOpsItem answered for another item: {got['OpsItemId']!r}"
    assert got["Title"] == title, f"Title read back as {got.get('Title')!r}, sent {title!r}"
    assert got.get("Source") == source, f"Source read back as {got.get('Source')!r}, sent {source!r}"
    assert got["Description"] == f"Runbook drift report for {title}", (
        f"Description read back as {got.get('Description')!r}"
    )
    for member in ("Category", "Severity", "Priority"):
        assert got.get(member) == sent[member], (
            f"{member} read back as {got.get(member)!r}, sent {sent[member]!r}"
        )
    assert got.get("OperationalData") == op_data, (
        f"OperationalData read back as {got.get('OperationalData')!r}, sent {op_data!r}"
    )
    assert got.get("RelatedOpsItems") == [{"OpsItemId": anchor_id}], (
        f"RelatedOpsItems read back as {got.get('RelatedOpsItems')!r}, sent the anchor item's id"
    )
    assert got.get("OpsItemType") == "/aws/issue", (
        f"an OpsItem created without a type read back as {got.get('OpsItemType')!r}, not /aws/issue"
    )
    assert got.get("Status") == "Open", f"a new OpsItem read back with Status {got.get('Status')!r}"

    anchor = _get_item(ssm, anchor_id)
    assert "RelatedOpsItems" not in anchor or anchor["RelatedOpsItems"] == [], (
        f"relating the new item to the anchor also wrote RelatedOpsItems onto the anchor: "
        f"{anchor.get('RelatedOpsItems')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
