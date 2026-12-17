"""untag-just-added-keys-restores-prior-tag-set."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "untag-just-added-keys-restores-prior-tag-set"
GROUP = "tagging"
SERVICES = ["dataexchange"]

_ID = re.compile(r"[a-zA-Z0-9]{30,40}")  # the model's Id pattern


def _gone_ok(undo, *codes):
    """Run ``undo``; only the listed not-found codes mean the resource is already gone."""

    def _run() -> None:
        try:
            undo()
        except ClientError as err:
            if err.response["Error"]["Code"] not in codes:
                raise

    return _run


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Untagging only the keys just added gives back the tag map listed before them, on a data set and
    on its revision independently; re-tagging an existing key overwrites it, so untagging it drops it."""
    dx = ctx.client("dataexchange")
    born_with = {"sim2real": CHECK, "tier": "bronze"}

    ds = dx.create_data_set(
        AssetType="S3_SNAPSHOT",
        Name=ctx.unique_name("sim2real-dx-tagset-"),
        Description="tag set restore",
        Tags=born_with,
    )
    ds_id, ds_arn = ds["Id"], ds["Arn"]
    assert isinstance(ds_id, str) and _ID.fullmatch(ds_id), f"CreateDataSet Id has an unexpected shape ({len(str(ds_id))} chars)"
    ds_form = rf"arn:[^:]+:dataexchange:{re.escape(ctx.region)}:{ctx.account}:data-sets/{re.escape(ds_id)}"
    assert re.fullmatch(ds_form, ds_arn), "CreateDataSet Arn is not this data set's ARN in this Region and account"
    ctx.on_cleanup(_gone_ok(lambda: dx.delete_data_set(DataSetId=ds_id), "ResourceNotFoundException"))

    rev = dx.create_revision(DataSetId=ds_id, Comment="tagged revision", Tags={"sim2real": CHECK})
    rev_id, rev_arn = rev["Id"], rev["Arn"]
    assert isinstance(rev_id, str) and _ID.fullmatch(rev_id), f"CreateRevision Id has an unexpected shape ({len(str(rev_id))} chars)"
    assert re.fullmatch(rf"{ds_form}/revisions/{re.escape(rev_id)}", rev_arn), (
        "CreateRevision Arn is not this revision's ARN under its data set"
    )
    assert ds_arn != rev_arn, "the data set and its revision carry the same ARN"
    ctx.on_cleanup(
        _gone_ok(lambda: dx.delete_revision(DataSetId=ds_id, RevisionId=rev_id), "ResourceNotFoundException")
    )

    before_ds = dx.list_tags_for_resource(ResourceArn=ds_arn)["Tags"]
    assert before_ds == born_with, f"data set created with {born_with!r} lists tags {before_ds!r}"
    before_rev = dx.list_tags_for_resource(ResourceArn=rev_arn)["Tags"]
    assert before_rev == {"sim2real": CHECK}, f"revision lists tags {before_rev!r}"

    extra = {"cost-centre": "cc-41", "stage": "trial"}
    dx.tag_resource(ResourceArn=ds_arn, Tags=extra)
    widened = dx.list_tags_for_resource(ResourceArn=ds_arn)["Tags"]
    assert widened == {**born_with, **extra}, f"after adding {sorted(extra)!r} the data set lists {widened!r}"
    rev_untouched = dx.list_tags_for_resource(ResourceArn=rev_arn)["Tags"]
    assert rev_untouched == before_rev, f"tagging the data set changed its revision's tags to {rev_untouched!r}"

    dx.untag_resource(ResourceArn=ds_arn, TagKeys=sorted(extra))
    restored = dx.list_tags_for_resource(ResourceArn=ds_arn)["Tags"]
    assert restored == before_ds, f"untagging {sorted(extra)!r} left {restored!r}, expected {before_ds!r}"
    read_back = dx.get_data_set(DataSetId=ds_id).get("Tags", {})
    assert read_back == before_ds, f"GetDataSet Tags after the restore read {read_back!r}"

    dx.tag_resource(ResourceArn=rev_arn, Tags={"stage": "trial"})
    dx.untag_resource(ResourceArn=rev_arn, TagKeys=["stage"])
    rev_restored = dx.list_tags_for_resource(ResourceArn=rev_arn)["Tags"]
    assert rev_restored == before_rev, f"revision tags after tag+untag are {rev_restored!r}, expected {before_rev!r}"

    dx.tag_resource(ResourceArn=ds_arn, Tags={"tier": "gold"})
    overwritten = dx.list_tags_for_resource(ResourceArn=ds_arn)["Tags"]
    assert overwritten == {"sim2real": CHECK, "tier": "gold"}, f"re-tagging tier listed {overwritten!r}"
    dx.untag_resource(ResourceArn=ds_arn, TagKeys=["tier"])
    dropped = dx.list_tags_for_resource(ResourceArn=ds_arn)["Tags"]
    assert dropped == {"sim2real": CHECK}, (
        f"untagging an overwritten key should remove it, not bring back its first value; got {dropped!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
