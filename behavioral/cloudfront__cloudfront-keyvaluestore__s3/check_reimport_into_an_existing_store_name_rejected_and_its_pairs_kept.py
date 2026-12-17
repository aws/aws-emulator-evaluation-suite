"""reimport-into-an-existing-store-name-rejected-and-its-pairs-kept."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "reimport-into-an-existing-store-name-rejected-and-its-pairs-kept"
GROUP = "import"
SERVICES = ["cloudfront", "cloudfront-keyvaluestore", "s3"]

_FILE_KEY = "pairs/source.json"


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a success fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _until(read, done, what, budget_s):
    """Read until ``done(value)``, backing off from 2 s; raise naming the last value."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s:.0f}s; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)


def _gone(cf, name):
    try:
        cf.describe_key_value_store(Name=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "EntityNotFound":
            return True
        raise
    return False


def _retire_store(cf, name):
    """Delete the store with its current ETag and wait until a read no longer finds it."""
    try:
        etag = cf.describe_key_value_store(Name=name)["ETag"]
        cf.delete_key_value_store(Name=name, IfMatch=etag)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "EntityNotFound":
            raise
    _until(lambda: _gone(cf, name), bool, f"store {name} gone", 180.0)


def _retire_bucket(s3, bucket):
    try:
        listed = s3.list_objects_v2(Bucket=bucket).get("Contents", [])
        if listed:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": [{"Key": o["Key"]} for o in listed]})
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _write_pairs(s3, bucket, pairs):
    body = json.dumps({"data": [{"key": k, "value": v} for k, v in pairs.items()]})
    s3.put_object(Bucket=bucket, Key=_FILE_KEY, Body=body.encode("utf-8"),
                  ContentType="application/json")


def _seeded_store(ctx, cf, name, source_arn):
    """Create ``name`` importing ``source_arn``, register its delete, and wait for READY."""
    arn = cf.create_key_value_store(
        Name=name, Comment="sim2real import once",
        ImportSource={"SourceType": "S3", "SourceARN": source_arn},
    )["KeyValueStore"]["ARN"]
    ctx.on_cleanup(lambda n=name: _retire_store(cf, n))
    status = _until(lambda: cf.describe_key_value_store(Name=name)["KeyValueStore"]["Status"],
                    lambda s: s == "READY", f"store {name} READY", 300.0)
    assert status == "READY", f"store {name} settled on {status!r}"
    return arn


def _all_pairs(kvs, arn):
    pairs = {}
    for page in kvs.get_paginator("list_keys").paginate(KvsARN=arn):
        for item in page.get("Items", []):
            pairs[item["Key"]] = item["Value"]
    return pairs


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """A file imports only when its store is first created: CreateKeyValueStore naming an
    existing store with a new ImportSource is refused EntityAlreadyExists and the store keeps
    its first pairs, while a new store name imports the same new file.

    Reference: https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/kvs-with-functions-create.html
    """
    cf = ctx.client("cloudfront")
    kvs = ctx.client("cloudfront-keyvaluestore")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-xsvc-kvsonce-")
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(lambda: _retire_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    source_arn = f"arn:aws:s3:::{bucket}/{_FILE_KEY}"

    original = {"colour": "blue", "size": "small"}
    _write_pairs(s3, bucket, original)
    name = ctx.unique_name("sim2real-xsvc-kvsonce-")
    arn = _seeded_store(ctx, cf, name, source_arn)
    first = _all_pairs(kvs, arn)
    assert first == original, f"the first import holds {first!r}, expected {original!r}"

    replacement = {"colour": "green", "shape": "round", "weight": "light"}
    _write_pairs(s3, bucket, replacement)
    got = _refusal(lambda: cf.create_key_value_store(
        Name=name, Comment="sim2real import once",
        ImportSource={"SourceType": "S3", "SourceARN": source_arn},
    ))
    assert got == ("EntityAlreadyExists", ""), (
        f"re-importing into the existing store {name} answered {got!r}"
    )

    kept = _all_pairs(kvs, arn)
    assert kept == original, f"after the refused re-import the store holds {kept!r}"
    count = kvs.describe_key_value_store(KvsARN=arn)["ItemCount"]
    assert count == len(original), f"after the refused re-import the store counts {count!r} items"

    twin = ctx.unique_name("sim2real-xsvc-kvsonce-")
    twin_arn = _seeded_store(ctx, cf, twin, source_arn)
    loaded = _all_pairs(kvs, twin_arn)
    assert loaded == replacement, f"a new store importing the new file holds {loaded!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
