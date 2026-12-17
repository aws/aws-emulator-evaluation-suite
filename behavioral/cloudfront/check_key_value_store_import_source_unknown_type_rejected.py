"""key-value-store-import-source-unknown-type-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "key-value-store-import-source-unknown-type-rejected"
GROUP = "key-value-store"
SERVICES = ["cloudfront"]

_EXPECTED = (
    "MalformedXML",
    "1 validation error detected: Value 'DYNAMODB' at 'importSource.sourceType' failed to satisfy "
    "constraint: Member must satisfy enum value set: [S3]",
)

_NOT_FOUND = ("EntityNotFound", "The specified KeyValueStore does not exist.")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises, except on ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the create to be refused, but it succeeded: {result!r}")


def _wait_for(read, done, *, budget_s: float, what: str):
    """Poll ``read()`` until ``done(value)``; raise naming ``what`` and the last value on timeout."""
    deadline = time.monotonic() + budget_s
    delay = 1.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen within {budget_s:.0f}s; last read {value!r}")
        time.sleep(delay)
        delay = min(delay * 1.5, 2.0)


def _empty_bucket_then_delete(s3, bucket: str) -> None:
    listed = s3.list_object_versions(Bucket=bucket)
    for v in listed.get("Versions", []) + listed.get("DeleteMarkers", []):
        s3.delete_object(Bucket=bucket, Key=v["Key"], VersionId=v["VersionId"])
    s3.delete_bucket(Bucket=bucket)


def _delete_store(cf, name: str) -> None:
    # A store still processing its import cannot be deleted; wait for it to leave PROVISIONING.
    current = _wait_for(
        lambda: cf.describe_key_value_store(Name=name),
        lambda r: r["KeyValueStore"]["Status"] != "PROVISIONING",
        budget_s=300, what=f"key value store {name} leaving PROVISIONING before delete",
    )
    cf.delete_key_value_store(Name=name, IfMatch=current["ETag"])


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateKeyValueStore refuses an import source whose SourceType is not S3 and creates no store,
    while the identical request naming SourceType S3 creates the store and it reaches READY.

    Reference: https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/kvs-with-functions-create.html
    """
    cf = ctx.client("cloudfront")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-kvs-srctype-").lower()[:63]
    create_args = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create_args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create_args)
    ctx.on_cleanup(_teardown(lambda: _empty_bucket_then_delete(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    source_key = "seed.json"
    s3.put_object(Bucket=bucket, Key=source_key, ContentType="application/json",
                  Body=json.dumps({"data": [{"key": "greeting", "value": "hello"}]}).encode())
    source_arn = f"arn:aws:s3:::{bucket}/{source_key}"

    name = ctx.unique_name("sim2real-kvs-srctype-")[:64]
    got = _refusal(lambda: cf.create_key_value_store(
        Name=name, ImportSource={"SourceType": "DYNAMODB", "SourceARN": source_arn},
    ))
    assert got == _EXPECTED, f"an import source of type DYNAMODB was refused with {got!r}, expected {_EXPECTED!r}"

    missing = _refusal(lambda: cf.describe_key_value_store(Name=name))
    assert missing == _NOT_FOUND, (
        f"after the refused create, describing the store answered {missing!r}, expected {_NOT_FOUND!r}"
    )

    created = cf.create_key_value_store(
        Name=name, ImportSource={"SourceType": "S3", "SourceARN": source_arn},
    )
    ctx.on_cleanup(_teardown(lambda: _delete_store(cf, name), "EntityNotFound"))
    assert created["KeyValueStore"]["Name"] == name, (
        f"the S3 import created a store named {created['KeyValueStore']['Name']!r}, sent {name!r}"
    )
    settled = _wait_for(
        lambda: cf.describe_key_value_store(Name=name)["KeyValueStore"],
        lambda s: s["Status"] != "PROVISIONING",
        budget_s=min(600.0, max(60.0, (ctx.time_left() or 900.0) - 240)),
        what="the S3 import into the key value store finishing",
    )
    assert settled["Status"] == "READY", (
        f"the store importing a valid S3 file ended {settled['Status']!r}, expected 'READY'"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
