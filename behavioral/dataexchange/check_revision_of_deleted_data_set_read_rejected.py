"""revision-of-deleted-data-set-read-rejected."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "revision-of-deleted-data-set-read-rejected"
GROUP = "cascade-delete"
SERVICES = ["dataexchange"]

_ID = re.compile(r"[a-zA-Z0-9]{30,40}")  # the model's Id pattern
_MISSING = "The requested resource was not found."


def _gone_ok(undo, *codes):
    """Run ``undo``; only the listed not-found codes mean the resource is already gone."""

    def _run() -> None:
        try:
            undo()
        except ClientError as err:
            if err.response["Error"]["Code"] not in codes:
                raise

    return _run


def _refusal(call):
    """``(code, message)`` of the ClientError ``call`` raises; a success is itself a failure."""
    try:
        answer = call()
    except ClientError as err:
        return err.response["Error"]["Code"], err.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _data_set_with_revision(ctx, dx, label):
    ds = dx.create_data_set(
        AssetType="S3_SNAPSHOT",
        Name=ctx.unique_name(f"sim2real-dx-{label}-"),
        Description=f"parent data set ({label})",
        Tags={"sim2real": CHECK},
    )
    ds_id = ds["Id"]
    assert isinstance(ds_id, str) and _ID.fullmatch(ds_id), f"CreateDataSet Id has an unexpected shape ({len(str(ds_id))} chars)"
    ctx.on_cleanup(_gone_ok(lambda: dx.delete_data_set(DataSetId=ds_id), "ResourceNotFoundException"))
    rev = dx.create_revision(DataSetId=ds_id, Comment=f"child of {label}", Tags={"sim2real": CHECK})
    rev_id = rev["Id"]
    assert isinstance(rev_id, str) and _ID.fullmatch(rev_id), f"CreateRevision Id has an unexpected shape ({len(str(rev_id))} chars)"
    ctx.on_cleanup(
        _gone_ok(lambda: dx.delete_revision(DataSetId=ds_id, RevisionId=rev_id), "ResourceNotFoundException")
    )
    return ds_id, rev_id


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Deleting a data set takes its unfinalized revision with it: GetRevision and UpdateRevision on that
    revision then fail ResourceNotFoundException, while a sibling data set's revision stays readable."""
    dx = ctx.client("dataexchange")
    doomed_ds, doomed_rev = _data_set_with_revision(ctx, dx, "doomed")
    kept_ds, kept_rev = _data_set_with_revision(ctx, dx, "kept")
    assert doomed_ds != kept_ds and doomed_rev != kept_rev, "two separately created data sets or revisions share an id"

    before = dx.get_revision(DataSetId=doomed_ds, RevisionId=doomed_rev)
    assert before["Id"] == doomed_rev and before["Finalized"] is False, (
        f"the doomed revision read before the delete as Id-match={before['Id'] == doomed_rev!r}, "
        f"Finalized={before.get('Finalized')!r}"
    )

    dx.delete_data_set(DataSetId=doomed_ds)

    got = _refusal(lambda: dx.get_revision(DataSetId=doomed_ds, RevisionId=doomed_rev))
    assert got == ("ResourceNotFoundException", _MISSING), f"GetRevision under a deleted data set gave {got!r}"

    updated = _refusal(
        lambda: dx.update_revision(DataSetId=doomed_ds, RevisionId=doomed_rev, Comment="after parent delete")
    )
    assert updated == ("ResourceNotFoundException", _MISSING), (
        f"UpdateRevision under a deleted data set gave {updated!r}"
    )

    parent = _refusal(lambda: dx.get_data_set(DataSetId=doomed_ds))
    assert parent == ("ResourceNotFoundException", _MISSING), f"GetDataSet on the deleted data set gave {parent!r}"

    sibling = dx.get_revision(DataSetId=kept_ds, RevisionId=kept_rev)
    assert sibling["Id"] == kept_rev and sibling["Comment"] == "child of kept", (
        f"the sibling data set's revision read back with Comment {sibling.get('Comment')!r}"
    )
    pages = dx.get_paginator("list_data_set_revisions").paginate(DataSetId=kept_ds)
    kept_listing = {r["Id"] for page in pages for r in page["Revisions"]}
    assert kept_rev in kept_listing, f"the sibling revision is missing from its data set's listing ({len(kept_listing)} ids)"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
