"""dataset-path-options-and-tags-read-back-as-created."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "dataset-path-options-and-tags-read-back-as-created"
GROUP = "dataset-definition"
SERVICES = ["databrew"]

_KEY = "drops/{region code}/batch-{run day}.csv"
_ROWS = "eu;3\nus;5\n"


def _swallow_missing(undo, *gone_codes: str):
    """Cleanup that runs ``undo``; only the resource's own not-found codes count as done."""

    def _run() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return _run


def _drain_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        doomed = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                  for v in page.get("Versions", []) + page.get("DeleteMarkers", [])]
        if doomed:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": doomed})
    s3.delete_bucket(Bucket=bucket)


def _not_found(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a success raises."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the read of a deleted dataset succeeded: {answer!r}")


def _poll_listed(db, name: str, done, wait_s: float = 60) -> list:
    """ListDatasets entries named ``name``, re-read until ``done`` holds or ``wait_s`` passes."""
    deadline = time.monotonic() + wait_s
    while True:
        hits = [d for page in db.get_paginator("list_datasets").paginate()
                for d in page["Datasets"] if d["Name"] == name]
        if done(hits) or time.monotonic() > deadline:
            return hits
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:representation", "concern:negative-classes",
      "plane:control")
def run(ctx) -> None:
    """A dataset's CSV options, parameterized S3 key, file limit, modified-date filter and tags
    read back from DescribeDataset and ListDatasets as CreateDataset set them; once deleted, a
    describe answers ResourceNotFoundException and ListDatasets no longer lists it.

    Reference: https://docs.aws.amazon.com/databrew/latest/dg/datasets.multiple-files.html
    Reference: https://docs.aws.amazon.com/databrew/latest/APIReference/API_DescribeDataset.html
    """
    s3 = ctx.client("s3")
    db = ctx.client("databrew")

    bucket = ctx.unique_name("sim2real-dbpath-src-").lower()
    params = {"Bucket": bucket}
    # S3 refuses a us-east-1 LocationConstraint; every other Region needs one.
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(_swallow_missing(lambda: _drain_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_object(Bucket=bucket, Key="drops/eu/batch-2026-01-05.csv", Body=_ROWS.encode())

    name = ctx.unique_name("sim2real-dbpath-ds-")
    fmt_options = {"Csv": {"Delimiter": ";", "HeaderRow": False}}
    s3_input = {"S3InputDefinition": {"Bucket": bucket, "Key": _KEY}}
    path_options = {
        "LastModifiedDateCondition": {
            "Expression": "(relative_after :edge)",
            "ValuesMap": {":edge": "-30d"},
        },
        "FilesLimit": {"MaxFiles": 2, "OrderedBy": "LAST_MODIFIED_DATE", "Order": "ASCENDING"},
        "Parameters": {
            "region code": {
                "Name": "region code",
                "Type": "String",
                "CreateColumn": True,
                "Filter": {"Expression": "(starts_with :lead)", "ValuesMap": {":lead": "e"}},
            },
            "run day": {
                "Name": "run day",
                "Type": "Datetime",
                "CreateColumn": False,
                "DatetimeOptions": {"Format": "yyyy-MM-dd"},
            },
        },
    }
    labels = {"sim2real": CHECK, "stage": "intake"}
    created = db.create_dataset(
        Name=name, Format="CSV", FormatOptions=fmt_options, Input=s3_input,
        PathOptions=path_options, Tags=labels,
    )
    ctx.on_cleanup(_swallow_missing(lambda: db.delete_dataset(Name=name),
                                    "ResourceNotFoundException"))
    assert created["Name"] == name, f"CreateDataset answered Name {created.get('Name')!r}"

    got = db.describe_dataset(Name=name)
    arn = got["ResourceArn"]
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:databrew:{re.escape(ctx.region)}:{ctx.account}:dataset/{re.escape(name)}",
        arn), f"ResourceArn has an unexpected form: {arn!r}"
    assert got["Name"] == name, f"described Name {got.get('Name')!r}"
    assert got["Format"] == "CSV", f"described Format {got.get('Format')!r}"
    assert got["Source"] == "S3", f"described Source {got.get('Source')!r}"
    assert got["FormatOptions"] == fmt_options, f"FormatOptions read back as {got['FormatOptions']!r}"
    assert got["Input"] == s3_input, f"Input read back as {got['Input']!r}"
    assert got["PathOptions"] == path_options, f"PathOptions read back as {got['PathOptions']!r}"
    assert got["Tags"] == labels, f"Tags read back as {got.get('Tags')!r}"

    # A new dataset may reach the list after its create returns; poll for it.
    listed = _poll_listed(db, name, lambda hits: len(hits) >= 1)
    assert len(listed) == 1, f"ListDatasets holds {len(listed)} entries named for the dataset"
    entry = listed[0]
    for member, want in (("FormatOptions", fmt_options), ("Input", s3_input),
                         ("PathOptions", path_options), ("Tags", labels)):
        assert entry.get(member) == want, (
            f"ListDatasets {member} is {entry.get(member)!r}, expected {want!r}")

    tag_read = db.list_tags_for_resource(ResourceArn=arn)["Tags"]
    assert tag_read == labels, f"ListTagsForResource gave {tag_read!r}, expected {labels!r}"

    db.delete_dataset(Name=name)
    code, message = _not_found(lambda: db.describe_dataset(Name=name))
    assert (code, message) == ("ResourceNotFoundException", f"Dataset {name} wasn't found."), (
        f"describe after delete gave {(code, message)!r}")
    # A deleted dataset may leave the list after its delete returns; poll for its absence.
    still_listed = _poll_listed(db, name, lambda hits: not hits)
    assert still_listed == [], f"ListDatasets still holds {len(still_listed)} entries for it"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
