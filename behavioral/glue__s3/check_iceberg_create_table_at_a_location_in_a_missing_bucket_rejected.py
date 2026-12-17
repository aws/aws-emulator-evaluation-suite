"""iceberg-create-table-at-a-location-in-a-missing-bucket-rejected."""
from __future__ import annotations

import json
from urllib.parse import urlparse

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "iceberg-create-table-at-a-location-in-a-missing-bucket-rejected"
GROUP = "iceberg-metadata-materialisation"
SERVICES = ["glue", "s3"]

_TAG = {"sim2real": "iceberg-create-missing-bucket"}
_COLUMNS = [{"Name": "sku", "Type": "string"}, {"Name": "qty", "Type": "int"}]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes mean it is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    """Delete every object Glue wrote under the bucket, then the bucket."""
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if keys:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": keys, "Quiet": True})
    s3.delete_bucket(Bucket=bucket)


def _iceberg_table(glue, db: str, name: str, location: str):
    return glue.create_table(
        DatabaseName=db,
        TableInput={
            "Name": name,
            "TableType": "EXTERNAL_TABLE",
            "StorageDescriptor": {"Location": location, "Columns": list(_COLUMNS)},
        },
        OpenTableFormatInput={"IcebergInput": {"MetadataOperation": "CREATE", "Version": "2"}},
    )


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Glue writes an Iceberg table's first metadata file into S3 at create, so a location whose
    bucket does not exist refuses CreateTable and catalogues nothing, while the same table at a
    location in an existing bucket is created with its metadata file readable there.
    """
    glue = ctx.client("glue")
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-xsvc-ice-own-")
    missing = ctx.unique_name("sim2real-xsvc-ice-none-")
    db = ctx.unique_name("sim2real_xsvc_icemiss_").replace("-", "_")

    create_args = {"Bucket": bucket}
    if ctx.region != "us-east-1":  # us-east-1 takes no LocationConstraint
        create_args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create_args)
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(
        Bucket=bucket, Tagging={"TagSet": [{"Key": k, "Value": v} for k, v in _TAG.items()]}
    )

    glue.create_database(DatabaseInput={"Name": db}, Tags=_TAG)
    ctx.on_cleanup(_teardown(lambda: glue.delete_database(Name=db), "EntityNotFoundException"))

    ctx.on_cleanup(_teardown(lambda: glue.delete_table(DatabaseName=db, Name="control"),
                             "EntityNotFoundException"))
    _iceberg_table(glue, db, "control", f"s3://{bucket}/tables/control")
    control_loc = glue.get_table(DatabaseName=db, Name="control")["Table"]["Parameters"][
        "metadata_location"]
    parsed = urlparse(control_loc)
    assert parsed.netloc == bucket, f"control metadata {control_loc!r} is outside the own bucket"
    meta = json.loads(
        s3.get_object(Bucket=bucket, Key=parsed.path.lstrip("/"))["Body"].read())
    assert meta["format-version"] == 2, f"control metadata format-version {meta['format-version']!r}"

    ctx.on_cleanup(_teardown(lambda: glue.delete_table(DatabaseName=db, Name="orphan"),
                             "EntityNotFoundException"))
    code, msg = _refusal(
        lambda: _iceberg_table(glue, db, "orphan", f"s3://{missing}/tables/orphan"))
    # The S3 error is quoted after its stable text with per-request ids, which are not compared.
    head, sep, s3_detail = msg.partition(" (Service: Amazon S3; ")
    assert (code, head) == (
        "InvalidInputException",
        "Exception occurred while writing metadata file to S3: The specified bucket does not exist",
    ), f"CreateTable at a missing bucket answered {(code, msg)!r}"
    assert sep and "Error Code: NoSuchBucket;" in s3_detail, (
        f"the refusal does not quote S3's NoSuchBucket answer: {msg!r}"
    )

    absent = _refusal(lambda: glue.get_table(DatabaseName=db, Name="orphan"))
    assert absent == ("EntityNotFoundException", "Entity Not Found"), (
        f"GetTable of the refused table answered {absent!r}, expected it not to exist"
    )
    names = {t["Name"] for p in glue.get_paginator("get_tables").paginate(DatabaseName=db)
             for t in p["TableList"]}
    assert names == {"control"}, f"database lists tables {sorted(names)!r}, expected only control"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
