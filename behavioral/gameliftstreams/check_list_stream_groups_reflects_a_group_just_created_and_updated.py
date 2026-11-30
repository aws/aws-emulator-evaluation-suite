"""list-stream-groups-reflects-a-group-just-created-and-updated."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-stream-groups-reflects-a-group-just-created-and-updated"
GROUP = "read-after-write"
SERVICES = ["gameliftstreams"]


def _discard(gls, arn):
    try:
        gls.delete_stream_group(Identifier=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _listed(gls, group_id):
    """The ListStreamGroups summary carrying ``group_id`` across every page, or None."""
    for page in gls.get_paginator("list_stream_groups").paginate(
        PaginationConfig={"PageSize": 25, "MaxItems": 2000}
    ):
        for item in page["Items"]:
            if item["Id"] == group_id:
                return item
    return None


def _until(read, accept, what, budget_s=900.0):
    """Repeat ``read`` until ``accept`` holds for its answer; raise naming ``what`` otherwise."""
    deadline = time.monotonic() + budget_s
    while True:
        got = read()
        if accept(got):
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not observed within {budget_s}s; last read {got!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListStreamGroups lists a stream group just created with the class and description it was
    given, and its summary follows a later UpdateStreamGroup description and the ACTIVE status.
    """
    gls = ctx.client("gameliftstreams")
    first_label = ctx.unique_name("sim2real-raw-a-")
    second_label = ctx.unique_name("sim2real-raw-b-")

    made = gls.create_stream_group(
        Description=first_label,
        StreamClass="gen6n_small",
        LocationConfigurations=[
            {"LocationName": ctx.region, "AlwaysOnCapacity": 0, "MaximumCapacity": 0}
        ],
        Tags={"sim2real": CHECK},
    )
    group_id, group_arn = made["Id"], made["Arn"]
    ctx.on_cleanup(lambda arn=group_arn: _discard(gls, arn))
    assert re.fullmatch(r"sg-[A-Za-z0-9]+", group_id), (
        f"CreateStreamGroup returned an Id of length {len(group_id)} that is not an sg- id"
    )
    expected_arn = (
        rf"arn:aws:gameliftstreams:{re.escape(ctx.region)}:{re.escape(ctx.account)}"
        rf":streamgroup/{re.escape(group_id)}"
    )
    assert re.fullmatch(expected_arn, group_arn), (
        "CreateStreamGroup returned an Arn that is not streamgroup/<its Id> here"
    )

    entry = _until(lambda: _listed(gls, group_id), bool, "the new group in ListStreamGroups")
    assert entry["Arn"] == group_arn, "the listed Arn differs from the one CreateStreamGroup returned"
    assert entry["Description"] == first_label, (
        f"listed Description {entry['Description']!r}, expected {first_label!r}"
    )
    assert entry["StreamClass"] == "gen6n_small", (
        f"listed StreamClass {entry['StreamClass']!r}, expected 'gen6n_small'"
    )

    settled = _until(
        lambda: gls.get_stream_group(Identifier=group_arn),
        lambda g: g["Status"] not in ("ACTIVATING", "UPDATING_LOCATIONS"),
        "a settled GetStreamGroup status",
    )
    assert settled["Status"] == "ACTIVE", (
        f"GetStreamGroup settled at {settled['Status']!r} ({settled.get('StatusReason')!r})"
    )
    _until(
        lambda: _listed(gls, group_id),
        lambda e: e and e["Status"] == "ACTIVE",
        "the ACTIVE status in the listed summary",
    )

    gls.update_stream_group(Identifier=group_arn, Description=second_label)
    renamed = _until(
        lambda: _listed(gls, group_id),
        lambda e: e and e["Description"] == second_label,
        "the updated Description in ListStreamGroups",
    )
    assert renamed["StreamClass"] == "gen6n_small", (
        f"an update to the description changed the listed class to {renamed['StreamClass']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
