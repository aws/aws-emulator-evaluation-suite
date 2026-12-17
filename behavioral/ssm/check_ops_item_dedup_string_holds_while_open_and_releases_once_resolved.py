"""ops-item-dedup-string-holds-while-open-and-releases-once-resolved."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ops-item-dedup-string-holds-while-open-and-releases-once-resolved"
GROUP = "opscenter"
SERVICES = ["ssm"]


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _create(ctx, ssm, title: str, dedup: str) -> str:
    made = ssm.create_ops_item(
        Title=title, Source="sim2real", Description="sim2real deduplicated item",
        OperationalData=_dedup_data(dedup), Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda i=made["OpsItemId"]: ssm.delete_ops_item(OpsItemId=i),
                             "OpsItemNotFoundException"))
    return made["OpsItemId"]


def _dedup_data(dedup: str) -> dict:
    return {"/aws/dedup": {"Type": "SearchableString",
                           "Value": json.dumps({"dedupString": dedup})}}


def _refusal(ctx, ssm, title: str, dedup: str) -> ClientError:
    """The error a create is refused with; an accepted create is registered for deletion and fails."""
    try:
        made = ssm.create_ops_item(
            Title=title, Source="sim2real", Description="sim2real deduplicated item",
            OperationalData=_dedup_data(dedup), Tags=[{"Key": "sim2real", "Value": CHECK}],
        )
    except ClientError as exc:
        return exc
    ctx.on_cleanup(_teardown(lambda i=made["OpsItemId"]: ssm.delete_ops_item(OpsItemId=i),
                             "OpsItemNotFoundException"))
    raise AssertionError(f"a duplicate of an open item was created as {made['OpsItemId']!r}")


def _titled(ctx, ssm, title: str, want: dict[str, str]) -> dict[str, str]:
    """OpsItem id -> status for this title, read until it equals ``want`` or the deadline."""
    deadline = time.monotonic() + min(90.0, (ctx.time_left() or 120.0) - 30.0)
    while True:
        found: dict[str, str] = {}
        token = None
        while True:
            page = ssm.describe_ops_items(
                OpsItemFilters=[{"Key": "Title", "Values": [title], "Operator": "Equal"}],
                **({"NextToken": token} if token else {}),
            )
            found.update({o["OpsItemId"]: o["Status"] for o in page["OpsItemSummaries"]})
            token = page.get("NextToken")
            if not token:
                break
        if found == want or time.monotonic() > deadline:
            return found
        time.sleep(2)


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A second OpsItem carrying an open item's deduplication string is refused and names that item;
    once the first is resolved the identical create succeeds and carries the same string.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/OpsCenter-working-deduplication.html
    """
    ssm = ctx.client("ssm")
    title = ctx.unique_name("sim2real-dedup-")
    dedup = ctx.unique_name("sim2real-dedup-string-")

    first = _create(ctx, ssm, title, dedup)

    refused = _refusal(ctx, ssm, title, dedup)
    error = refused.response["Error"]
    stated = error["Message"].split(" (Service: ", 1)[0]
    assert (error["Code"], stated) == (
        "OpsItemAlreadyExistsException",
        f"OpsItem already exists., existing opsitem id: {first}",
    ), f"the duplicate create was refused with {error!r}"
    assert refused.response.get("OpsItemId") == first, (
        f"the refusal named item {refused.response.get('OpsItemId')!r}, not the open one"
    )
    listed = _titled(ctx, ssm, title, {first: "Open"})
    assert listed == {first: "Open"}, f"after the refused duplicate the title lists {listed!r}"

    ssm.update_ops_item(OpsItemId=first, Status="Resolved")
    second = _create(ctx, ssm, title, dedup)
    assert second != first, "the create after resolving returned the resolved item's id"

    listed = _titled(ctx, ssm, title, {first: "Resolved", second: "Open"})
    assert listed == {first: "Resolved", second: "Open"}, (
        f"after resolving and re-creating, the title lists {listed!r}"
    )
    carried = ssm.get_ops_item(OpsItemId=second)["OpsItem"]["OperationalData"]["/aws/dedup"]
    assert json.loads(carried["Value"]) == {"dedupString": dedup}, (
        f"the new item carries deduplication data {carried!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
