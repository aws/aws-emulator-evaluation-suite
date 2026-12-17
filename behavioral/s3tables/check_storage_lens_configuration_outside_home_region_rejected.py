"""storage-lens-configuration-outside-home-region-rejected."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "storage-lens-configuration-outside-home-region-rejected"
GROUP = "storage-lens"
SERVICES = ["s3tables"]

_MISSING = "The specified Storage Lens configuration does not exist."


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises, unless the code means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _listed(client) -> dict[str, dict]:
    """Every configuration ListStorageLensConfigurations returns, by id, across all pages."""
    found: dict[str, dict] = {}
    kwargs: dict = {}
    for _ in range(50):
        page = client.list_storage_lens_configurations(**kwargs)
        for row in page["storageLensConfigurations"]:
            found[row["id"]] = row
        token = page.get("nextToken")
        if not token:
            return found
        kwargs = {"nextToken": token}
    raise AssertionError("ListStorageLensConfigurations kept returning nextToken after 50 pages")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A Storage Lens for Tables configuration exists only in its home Region: another Region
    refuses Get and Delete with NotFoundException and does not list it, and the home copy survives.
    """
    home = ctx.client("s3tables")
    other_region = "us-west-2" if ctx.region == "us-east-1" else "us-east-1"
    other = ctx.client("s3tables", region=other_region)

    bucket = ctx.unique_name("sim2real-behav-s3t-lens-")
    bucket_arn = home.create_table_bucket(name=bucket, tags={"sim2real": CHECK})["arn"]
    ctx.on_cleanup(
        _teardown(lambda: home.delete_table_bucket(tableBucketARN=bucket_arn), "NotFoundException")
    )
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:s3tables:{re.escape(ctx.region)}:{ctx.account}:bucket/{re.escape(bucket)}",
        bucket_arn,
    ), f"CreateTableBucket returned an ARN of unexpected form: {bucket_arn!r}"

    lens_id = ctx.unique_name("sim2real-behav-s3t-lens-cfg-")
    config = {
        "id": lens_id,
        "isEnabled": True,
        "advancedMetricsCategories": [],
        "include": {"tableBuckets": [bucket_arn]},
    }
    lens_arn = home.put_storage_lens_configuration(
        storageLensId=lens_id, storageLensConfiguration=config, tags={"sim2real": CHECK}
    )["arn"]
    ctx.on_cleanup(
        _teardown(
            lambda: home.delete_storage_lens_configuration(storageLensId=lens_id),
            "NotFoundException",
        )
    )
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:s3tables:{re.escape(ctx.region)}:{ctx.account}:storage-lens/{re.escape(lens_id)}",
        lens_arn,
    ), f"PutStorageLensConfiguration returned an ARN not in the home Region: {lens_arn!r}"

    stored = home.get_storage_lens_configuration(storageLensId=lens_id)["storageLensConfiguration"]
    assert stored["id"] == lens_id and stored["storageLensArn"] == lens_arn, (
        f"the home Region read back id {stored.get('id')!r}, arn {stored.get('storageLensArn')!r}"
    )
    row = _listed(home).get(lens_id)
    assert row is not None, "the home Region does not list the configuration it just stored"
    assert row["homeRegion"] == ctx.region, (
        f"the home listing reports homeRegion {row['homeRegion']!r}, expected {ctx.region!r}"
    )

    code, msg = _refusal(lambda: other.get_storage_lens_configuration(storageLensId=lens_id))
    assert (code, msg) == ("NotFoundException", _MISSING), (
        f"a Get from {other_region} answered {code!r} {msg!r}, expected NotFoundException {_MISSING!r}"
    )
    assert lens_id not in _listed(other), (
        f"{other_region} lists a configuration whose home Region is {ctx.region}"
    )

    code, msg = _refusal(lambda: other.delete_storage_lens_configuration(storageLensId=lens_id))
    assert (code, msg) == ("NotFoundException", _MISSING), (
        f"a Delete from {other_region} answered {code!r} {msg!r}, expected NotFoundException"
    )

    after = home.get_storage_lens_configuration(storageLensId=lens_id)["storageLensConfiguration"]
    assert after == stored, (
        f"the home configuration changed after the refused Delete elsewhere: {after!r} vs {stored!r}"
    )
    row = _listed(home).get(lens_id)
    assert row is not None and row["isEnabled"] is True, (
        f"the home listing lost or altered the configuration after the refused Delete: {row!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
