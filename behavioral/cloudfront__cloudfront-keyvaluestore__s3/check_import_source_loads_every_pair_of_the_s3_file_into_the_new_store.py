"""import-source-loads-every-pair-of-the-s3-file-into-the-new-store."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "import-source-loads-every-pair-of-the-s3-file-into-the-new-store"
GROUP = "import"
SERVICES = ["cloudfront", "cloudfront-keyvaluestore", "s3"]

_FILE_KEY = "pairs/seed.json"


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


def _not_found(call):
    """True once ``call`` raises EntityNotFound; any other error propagates."""
    try:
        call()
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
    _until(lambda: _not_found(lambda: cf.describe_key_value_store(Name=name)), bool,
           f"store {name} gone", 180.0)


def _retire_bucket(s3, bucket):
    try:
        listed = s3.list_objects_v2(Bucket=bucket).get("Contents", [])
        if listed:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": [{"Key": o["Key"]} for o in listed]})
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _all_pairs(kvs, arn):
    pairs = {}
    for page in kvs.get_paginator("list_keys").paginate(KvsARN=arn):
        for item in page.get("Items", []):
            pairs[item["Key"]] = item["Value"]
    return pairs


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A store created with an S3 ImportSource holds exactly the key-value pairs of that JSON
    file once READY, readable through the key value store data plane.

    Reference: https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/kvs-with-functions-create.html
    Reference: https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/kvs-with-functions-create-s3-kvp.html
    """
    cf = ctx.client("cloudfront")
    kvs = ctx.client("cloudfront-keyvaluestore")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-xsvc-kvsimp-")
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(lambda: _retire_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    expected = {
        f"route-{bucket[-6:]}": "/tenants/alpha",
        "flag.beta": "on",
        "greeting": "hello from the seed file",
    }
    s3.put_object(Bucket=bucket, Key=_FILE_KEY, ContentType="application/json", Body=json.dumps(
        {"data": [{"key": k, "value": v} for k, v in expected.items()]}).encode("utf-8"))

    name = ctx.unique_name("sim2real-xsvc-kvsimp-")
    created = cf.create_key_value_store(
        Name=name, Comment="sim2real seeded from s3",
        ImportSource={"SourceType": "S3", "SourceARN": f"arn:aws:s3:::{bucket}/{_FILE_KEY}"},
    )["KeyValueStore"]
    ctx.on_cleanup(lambda: _retire_store(cf, name))
    assert created["Name"] == name, f"CreateKeyValueStore named the store {created['Name']!r}"
    assert created["Status"] in ("PROVISIONING", "READY"), (
        f"CreateKeyValueStore reported status {created['Status']!r}"
    )

    status = _until(lambda: cf.describe_key_value_store(Name=name)["KeyValueStore"]["Status"],
                    lambda s: s == "READY", f"store {name} READY", 300.0)
    assert status == "READY", f"the imported store settled on {status!r}"

    arn = created["ARN"]
    pairs = _all_pairs(kvs, arn)
    assert pairs == expected, f"the imported store lists {pairs!r}, expected {expected!r}"

    described = kvs.describe_key_value_store(KvsARN=arn)
    assert described["ItemCount"] == len(expected), (
        f"the data plane counts {described['ItemCount']!r} items, expected {len(expected)}"
    )
    one = kvs.get_key(KvsARN=arn, Key="greeting")
    assert one["Value"] == expected["greeting"], f"GetKey greeting returned {one['Value']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
