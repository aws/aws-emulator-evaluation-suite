"""list-channels-item-agrees-with-describe-channel."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-channels-item-agrees-with-describe-channel"
GROUP = "state"
SERVICES = ["mediapackage"]

# Members a Channel carries in both a ListChannels item and DescribeChannel's output.
_MEMBERS = (
    "Arn", "CreatedAt", "Description", "EgressAccessLogs", "HlsIngest", "Id",
    "IngressAccessLogs", "Tags",
)


def _remove_channel(mp, channel_id):
    """Delete the channel; NotFoundException means it is already gone."""
    try:
        mp.delete_channel(Id=channel_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise


def _listed(mp, wanted):
    """The ListChannels items whose Id is in ``wanted``, read across every page."""
    found = {}
    for page in mp.get_paginator("list_channels").paginate(PaginationConfig={"PageSize": 50}):
        for item in page.get("Channels", []):
            if item.get("Id") in wanted:
                found[item["Id"]] = item
    return found


def _poll_listed(mp, wanted, budget_s):
    """Read ListChannels until every id in ``wanted`` is listed; raise when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        found = _listed(mp, wanted)
        if set(found) == set(wanted):
            return found
        if time.monotonic() > deadline:
            raise AssertionError(
                f"ListChannels listed {sorted(found)} of the created channels {sorted(wanted)} "
                f"within {budget_s:.0f}s"
            )
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """For each of two channels, its ListChannels item and DescribeChannel's output agree on every
    member a channel carries, so a list consumer sees the same channel a direct read returns."""
    mp = ctx.client("mediapackage")
    first = ctx.unique_name("sim2real-mplist-a-")
    second = ctx.unique_name("sim2real-mplist-b-")

    mp.create_channel(Id=first, Description="first of two", Tags={"sim2real": "list-agree"})
    ctx.on_cleanup(lambda cid=first: _remove_channel(mp, cid))
    mp.create_channel(Id=second, Tags={"sim2real": "list-agree", "order": "second"})
    ctx.on_cleanup(lambda cid=second: _remove_channel(mp, cid))

    left = ctx.time_left()
    budget = 60.0 if left is None else max(5.0, min(60.0, left - 30.0))
    items = _poll_listed(mp, {first, second}, budget)

    arn_form = rf"arn:aws[a-z-]*:mediapackage:{re.escape(ctx.region)}:{ctx.account}:channels/[0-9a-f]{{32}}"
    for channel_id in (first, second):
        item = items[channel_id]
        described = mp.describe_channel(Id=channel_id)
        present_listed = sorted(k for k in _MEMBERS if k in item)
        present_described = sorted(k for k in _MEMBERS if k in described)
        assert present_listed == present_described, (
            f"{channel_id}: ListChannels item carries {present_listed}, "
            f"DescribeChannel carries {present_described}"
        )
        differing = sorted(k for k in _MEMBERS if item.get(k) != described.get(k))
        assert differing == [], (
            f"{channel_id}: ListChannels item and DescribeChannel disagree on {differing}"
        )
        assert {"Arn", "CreatedAt", "HlsIngest", "Id", "Tags"} <= set(present_described), (
            f"{channel_id}: DescribeChannel lacks members it always returns; it has {present_described}"
        )
        assert re.fullmatch(arn_form, described["Arn"]), (
            f"{channel_id}: Arn of length {len(described['Arn'])} is not in the channels/<32 hex> form"
        )
        assert re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}.*", described["CreatedAt"]), (
            f"{channel_id}: CreatedAt {described['CreatedAt']!r} is not an ISO 8601 timestamp"
        )
        urls = [e.get("Url", "") for e in described["HlsIngest"].get("IngestEndpoints", [])]
        assert len(urls) == 2 and all(re.fullmatch(r"https://[^/\s]+/\S+", u) for u in urls), (
            f"{channel_id}: HlsIngest carries {len(urls)} input URLs, expected two https:// URLs"
        )

    assert items[first]["Description"] == "first of two", (
        f"first channel listed with Description {items[first].get('Description')!r}"
    )
    assert "Description" not in items[second], (
        f"second channel, created with no Description, listed with {items[second].get('Description')!r}"
    )
    assert items[first]["Arn"] != items[second]["Arn"], "both channels listed with one Arn"
    assert items[second]["Tags"] == {"sim2real": "list-agree", "order": "second"}, (
        f"second channel listed with Tags {items[second]['Tags']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
