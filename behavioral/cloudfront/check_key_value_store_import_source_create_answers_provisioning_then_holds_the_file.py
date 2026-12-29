"""key-value-store-import-source-create-answers-provisioning-then-holds-the-file."""
from __future__ import annotations

import json
import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "key-value-store-import-source-create-answers-provisioning-then-holds-the-file"
GROUP = "key-value-store"
SERVICES = ["cloudfront"]

_PAIR_KEYS = ("alpha", "beta", "gamma")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises on any failure but the resource's not-found."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _poll(read, done, what: str, ctx, cap_s: float = 480.0):
    """Read until ``done(value)``; raise naming ``what`` and the last value at the deadline."""
    left = ctx.time_left()
    budget = cap_s if left is None else max(5.0, min(cap_s, left - 120.0))
    deadline = time.monotonic() + budget
    delay = 1.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"timed out waiting for {what}; last read {value!r}")
        time.sleep(delay)
        delay = min(delay * 1.5, 2.0)


def _purge_bucket(s3, bucket: str) -> None:
    """Delete every object version, then the bucket."""
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        doomed = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                  for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
        if doomed:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": doomed, "Quiet": True})
    s3.delete_bucket(Bucket=bucket)


def _remove_store(cf, name: str, ctx) -> None:
    """Wait out the import, delete with the current ETag, and wait for EntityNotFound."""
    _poll(lambda: cf.describe_key_value_store(Name=name)["KeyValueStore"]["Status"],
          lambda s: s != "PROVISIONING", f"store {name} to finish its import before delete", ctx,
          cap_s=240.0)
    cf.delete_key_value_store(Name=name, IfMatch=cf.describe_key_value_store(Name=name)["ETag"])
    for _ in range(30):
        try:
            cf.describe_key_value_store(Name=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "EntityNotFound":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"key value store {name} still readable after its delete")


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation", "plane:data",
      "plane:control", "dp:api")
def run(ctx) -> None:
    """CreateKeyValueStore with an S3 ImportSource answers Status PROVISIONING, and the store then
    reaches READY holding exactly the file's pairs on its key value data plane.

    Reference: https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/kvs-with-functions-create-s3-kvp.html
    Reference: https://docs.aws.amazon.com/cloudfront/latest/APIReference/API_CreateKeyValueStore.html
    """
    cf = ctx.client("cloudfront")
    kvs = ctx.client("cloudfront-keyvaluestore")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-kvsprov-").lower()[:63]
    bucket_args = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        bucket_args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**bucket_args)
    ctx.on_cleanup(_teardown(lambda: _purge_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    pairs = {k: f"{k}-{secrets.token_hex(4)}" for k in _PAIR_KEYS}
    object_key = "seed/pairs.json"
    s3.put_object(Bucket=bucket, Key=object_key, ContentType="application/json",
                  Body=json.dumps({"data": [{"key": k, "value": v} for k, v in pairs.items()]}).encode())

    name = ctx.unique_name("sim2real-kvsprov-")[:64]
    answer = cf.create_key_value_store(
        Name=name, Comment="seeded from s3",
        ImportSource={"SourceType": "S3", "SourceARN": f"arn:aws:s3:::{bucket}/{object_key}"},
    )
    ctx.on_cleanup(_teardown(lambda: _remove_store(cf, name, ctx), "EntityNotFound"))
    store = answer["KeyValueStore"]
    # The create's own response reports the state the import starts the store in.
    assert store["Status"] == "PROVISIONING", (
        f"CreateKeyValueStore with an ImportSource answered Status {store['Status']!r}"
    )
    assert store["Name"] == name, f"the create answered Name {store['Name']!r}, sent {name!r}"

    settled = _poll(lambda: cf.describe_key_value_store(Name=name)["KeyValueStore"],
                    lambda s: s["Status"] != "PROVISIONING", "the import to finish", ctx)
    assert settled["Status"] == "READY", f"the import of a valid file ended {settled['Status']!r}"
    assert settled["ARN"] == store["ARN"], "DescribeKeyValueStore names another ARN than the create"

    meta = kvs.describe_key_value_store(KvsARN=store["ARN"])
    assert meta["ItemCount"] == len(pairs), (
        f"the data plane counts {meta['ItemCount']!r} items, the file held {len(pairs)}"
    )
    held = {}
    for page in kvs.get_paginator("list_keys").paginate(KvsARN=store["ARN"]):
        held.update({item["Key"]: item["Value"] for item in page.get("Items") or []})
    assert held == pairs, f"the store holds keys {sorted(held)!r}, the file held {sorted(pairs)!r}"
    one = kvs.get_key(KvsARN=store["ARN"], Key=_PAIR_KEYS[0])
    assert one["Value"] == pairs[_PAIR_KEYS[0]], "GetKey answered another value than the file's"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
