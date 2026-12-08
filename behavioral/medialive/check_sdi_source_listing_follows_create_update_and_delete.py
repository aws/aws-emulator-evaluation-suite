"""sdi-source-listing-follows-create-update-and-delete."""

from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "sdi-source-listing-follows-create-update-and-delete"
GROUP = "sdi-sources"
SERVICES = ["medialive"]

_ID = re.compile(r"^[0-9]+$")
_STATES = {"IDLE", "IN_USE", "DELETED"}


def _listed(ml) -> dict:
    """Every SDI source ListSdiSources returns, followed across pages, keyed by id."""
    seen: dict = {}
    for page in ml.get_paginator("list_sdi_sources").paginate():
        for item in page["SdiSources"]:
            seen[item["Id"]] = item
    return seen


def _await_listing(ml, ok, what: str, budget_s: float) -> dict:
    """Re-list until ok(listing) holds; raise quoting the last listing's own entries."""
    deadline = time.monotonic() + budget_s
    while True:
        listing = _listed(ml)
        if ok(listing):
            return listing
        if time.monotonic() >= deadline:
            raise AssertionError(f"{what} not seen within {budget_s:.0f}s")
        time.sleep(2)


def _summary(entry: dict) -> tuple:
    """The settings the check sends: name, type and mode; State is graded only as an enum value."""
    assert entry.get("State") in _STATES, f"SDI source State {entry.get('State')!r} is no SdiSourceState"
    return entry.get("Name"), entry.get("Type"), entry.get("Mode")


def _drop_sdi(ml, sdi_id: str) -> None:
    """Delete an SDI source; one already deleted or unknown counts as gone."""
    try:
        ml.delete_sdi_source(SdiSourceId=sdi_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListSdiSources lists each new SDI source as created, shows its update in place, and drops
    it once deleted while an untouched sibling stays listed.
    """
    ml = ctx.client("medialive")
    budget = max(30.0, min(120.0, ctx.time_left() / 4))
    single_name = ctx.unique_name("sim2real-sdi-cam-")
    quad_name = ctx.unique_name("sim2real-sdi-quad-")
    renamed = ctx.unique_name("sim2real-sdi-cam-b-")

    single = ml.create_sdi_source(
        Name=single_name, Type="SINGLE", Tags={"sim2real": CHECK}
    )["SdiSource"]
    ctx.on_cleanup(lambda sid=single["Id"]: _drop_sdi(ml, sid))
    assert _ID.match(single["Id"]), f"SDI source id {single['Id']!r} is not numeric"
    assert single["Arn"] == (
        f"arn:aws:medialive:{ctx.region}:{ctx.account}:sdiSource:{single['Id']}"
    ), f"SDI source ARN has shape {single['Arn'].split(':')[:5]!r} and does not end in its id"

    quad = ml.create_sdi_source(
        Name=quad_name, Type="QUAD", Mode="INTERLEAVE", Tags={"sim2real": CHECK}
    )["SdiSource"]
    ctx.on_cleanup(lambda sid=quad["Id"]: _drop_sdi(ml, sid))
    assert _ID.match(quad["Id"]), f"SDI source id {quad['Id']!r} is not numeric"
    assert quad["Id"] != single["Id"], "two SDI sources were given the same id"

    listing = _await_listing(
        ml, lambda got: single["Id"] in got and quad["Id"] in got,
        "both new SDI sources in ListSdiSources", budget,
    )
    got_single, got_quad = listing[single["Id"]], listing[quad["Id"]]
    assert _summary(got_single) == (single_name, "SINGLE", None), (
        f"listed single-link source reads {_summary(got_single)!r}"
    )
    assert got_single["Arn"] == single["Arn"], "listed ARN differs from the one CreateSdiSource returned"
    assert got_single["Inputs"] == [], f"an unattached source lists inputs {got_single['Inputs']!r}"
    sibling = _summary(got_quad)
    assert sibling == (quad_name, "QUAD", "INTERLEAVE"), (
        f"listed quad-link source reads {sibling!r}"
    )

    updated = ml.update_sdi_source(
        SdiSourceId=single["Id"], Name=renamed, Type="QUAD", Mode="QUADRANT"
    )["SdiSource"]
    assert (updated["Id"],) + _summary(updated) == (single["Id"], renamed, "QUAD", "QUADRANT"), (
        f"UpdateSdiSource answered {_summary(updated)!r}"
    )
    listing = _await_listing(
        ml, lambda got: _summary(got.get(single["Id"], {}))[0] == renamed,
        "the renamed SDI source in ListSdiSources", budget,
    )
    assert _summary(listing[single["Id"]]) == (renamed, "QUAD", "QUADRANT"), (
        f"after the update the source lists as {_summary(listing[single['Id']])!r}"
    )
    assert _summary(listing[quad["Id"]]) == sibling, (
        f"the untouched sibling now lists as {_summary(listing[quad['Id']])!r}"
    )

    gone = ml.delete_sdi_source(SdiSourceId=single["Id"])["SdiSource"]
    assert (gone["Id"],) + _summary(gone) == (single["Id"], renamed, "QUAD", "QUADRANT"), (
        f"DeleteSdiSource answered {gone.get('Id')!r} {_summary(gone)!r}"
    )
    listing = _await_listing(
        ml, lambda got: single["Id"] not in got,
        "the deleted SDI source leaving ListSdiSources", budget,
    )
    assert quad["Id"] in listing, "deleting one SDI source removed its sibling from the listing"
    assert _summary(listing[quad["Id"]]) == sibling, (
        f"the sibling lists as {_summary(listing[quad['Id']])!r} after the other's delete"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
