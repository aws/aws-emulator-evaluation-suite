"""list-data-sets-entry-agrees-with-get-data-set."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-data-sets-entry-agrees-with-get-data-set"
GROUP = "listing-consistency"
SERVICES = ["dataexchange"]

_ID = re.compile(r"[a-zA-Z0-9]{30,40}")  # the model's Id pattern
_COMPARED = ("Arn", "AssetType", "CreatedAt", "Description", "Id", "Name", "Origin", "UpdatedAt")


def _gone_ok(undo, *codes):
    """Run ``undo``; only the listed not-found codes mean the resource is already gone."""

    def _run() -> None:
        try:
            undo()
        except ClientError as err:
            if err.response["Error"]["Code"] not in codes:
                raise

    return _run


def _owned_entry(dx, data_set_id):
    """The OWNED ListDataSets entry for ``data_set_id`` across every page, or None."""
    for page in dx.get_paginator("list_data_sets").paginate(Origin="OWNED"):
        for entry in page["DataSets"]:
            if entry["Id"] == data_set_id:
                return entry
    return None


def _entry_matching(dx, data_set_id, want_name, budget_s):
    """Poll the listing until the entry carries ``want_name``; raise on timeout."""
    deadline = time.monotonic() + budget_s
    seen = None
    while True:
        seen = _owned_entry(dx, data_set_id)
        if seen is not None and seen["Name"] == want_name:
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(
                f"ListDataSets(Origin=OWNED) never showed the data set named {want_name!r}; last entry {seen!r}"
            )
        time.sleep(2)


def _same_fields(listed, got, label):
    for key in _COMPARED:
        assert key in listed, f"{label}: ListDataSets entry lacks {key}; entry keys {sorted(listed)!r}"
        assert listed[key] == got[key], (
            f"{label}: ListDataSets {key}={listed[key]!r} but GetDataSet {key}={got.get(key)!r}"
        )
    for key in ("SourceId", "OriginDetails"):
        assert (key in listed) == (key in got), (
            f"{label}: {key} present in list={key in listed!r}, in get={key in got!r}"
        )


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An owned data set's ListDataSets(Origin=OWNED) entry and its GetDataSet agree field by field,
    before and after UpdateDataSet renames it, and the update moves UpdatedAt forward in both."""
    dx = ctx.client("dataexchange")
    left = ctx.time_left()
    budget = 120.0 if left is None else max(10.0, min(120.0, left - 60.0))

    first_name = ctx.unique_name("sim2real-dx-listed-")
    made = dx.create_data_set(
        AssetType="S3_SNAPSHOT",
        Name=first_name,
        Description="catalogue entry compared between list and get",
        Tags={"sim2real": CHECK},
    )
    ds_id = made["Id"]
    assert isinstance(ds_id, str) and _ID.fullmatch(ds_id), f"CreateDataSet Id has an unexpected shape ({len(str(ds_id))} chars)"
    arn_form = rf"arn:[^:]+:dataexchange:{re.escape(ctx.region)}:{ctx.account}:data-sets/{re.escape(ds_id)}"
    assert re.fullmatch(arn_form, made["Arn"]), "CreateDataSet Arn is not this data set's ARN in this Region and account"
    ctx.on_cleanup(_gone_ok(lambda: dx.delete_data_set(DataSetId=ds_id), "ResourceNotFoundException"))

    listed = _entry_matching(dx, ds_id, first_name, budget)
    got = dx.get_data_set(DataSetId=ds_id)
    assert got["Origin"] == "OWNED", f"a data set this account created reads Origin {got['Origin']!r}"
    _same_fields(listed, got, "after create")

    second_name = ctx.unique_name("sim2real-dx-renamed-")
    dx.update_data_set(DataSetId=ds_id, Name=second_name, Description="renamed and re-described")

    relisted = _entry_matching(dx, ds_id, second_name, budget)
    regot = dx.get_data_set(DataSetId=ds_id)
    assert regot["Name"] == second_name, f"GetDataSet after rename reads Name {regot['Name']!r}"
    assert regot["Description"] == "renamed and re-described", (
        f"GetDataSet after update reads Description {regot['Description']!r}"
    )
    _same_fields(relisted, regot, "after update")
    assert regot["UpdatedAt"] > got["UpdatedAt"], (
        f"UpdatedAt did not advance on update: {got['UpdatedAt']!r} then {regot['UpdatedAt']!r}"
    )
    assert regot["CreatedAt"] == got["CreatedAt"], (
        f"CreatedAt changed on update: {got['CreatedAt']!r} then {regot['CreatedAt']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
