"""s3-logging-configuration-adds-delivery-grant-to-bucket-policy."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "s3-logging-configuration-adds-delivery-grant-to-bucket-policy"
GROUP = "cross-service"
SERVICES = ["ivschat", "s3"]


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _drop_bucket(s3, bucket: str) -> None:
    """Delete any object the log delivery service wrote, then the bucket."""
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _as_list(value) -> list:
    return value if isinstance(value, list) else [value]


def _bucket_policy(s3, bucket: str) -> dict:
    return json.loads(s3.get_bucket_policy(Bucket=bucket)["Policy"])


def _settled_state(ivschat, arn: str) -> str:
    state = "CREATING"
    for attempt in range(10):
        state = ivschat.get_logging_configuration(identifier=arn)["state"]
        if state != "CREATING":
            break
        time.sleep(min(2 ** attempt, 15))
    return state


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Creating an S3 logging configuration adds a statement letting the log delivery service put
    objects under AWSLogs/<account>/ to the bucket's policy and keeps the statement already there.

    Reference: https://docs.aws.amazon.com/ivs/latest/ChatUserGuide/chat-logging.html
    """
    ivschat = ctx.client("ivschat")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-xsvc-chatpol-").lower()
    params = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(_teardown(lambda: _drop_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    owner_read = {
        "Sid": "OwnerReadsLogs",
        "Effect": "Allow",
        "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
        "Action": "s3:GetObject",
        "Resource": f"arn:aws:s3:::{bucket}/*",
    }
    s3.put_bucket_policy(
        Bucket=bucket, Policy=json.dumps({"Version": "2012-10-17", "Statement": [owner_read]})
    )
    before = _bucket_policy(s3, bucket)["Statement"]
    assert [s.get("Sid") for s in before] == ["OwnerReadsLogs"], (
        f"the bucket should start with only its own statement, got {before!r}"
    )

    cfg_arn = ivschat.create_logging_configuration(
        name=ctx.unique_name("sim2real-xsvc-chatpol"),
        destinationConfiguration={"s3": {"bucketName": bucket}},
        tags={"sim2real": CHECK},
    )["arn"]
    ctx.on_cleanup(
        _teardown(lambda: ivschat.delete_logging_configuration(identifier=cfg_arn),
                  "ResourceNotFoundException")
    )
    assert re.fullmatch(
        rf"arn:aws:ivschat:{re.escape(ctx.region)}:{re.escape(ctx.account)}:logging-configuration/[A-Za-z0-9]{{12}}",
        cfg_arn,
    ), f"logging configuration ARN has an unexpected shape: {cfg_arn!r}"
    state = _settled_state(ivschat, cfg_arn)
    assert state == "ACTIVE", f"logging configuration reached {state!r}, expected ACTIVE"

    after = _bucket_policy(s3, bucket)["Statement"]
    kept = [s for s in after if s.get("Sid") == "OwnerReadsLogs"]
    assert len(kept) == 1, f"the bucket's own statement was not kept exactly once: {after!r}"
    assert kept[0] == owner_read, f"the bucket's own statement changed: {kept[0]!r}, sent {owner_read!r}"

    log_prefix = f"arn:aws:s3:::{bucket}/AWSLogs/{ctx.account}/"
    grants = [
        s
        for s in after
        if s.get("Effect") == "Allow"
        and "delivery.logs.amazonaws.com" in _as_list(s.get("Principal", {}).get("Service", []))
        and "s3:PutObject" in _as_list(s.get("Action", []))
    ]
    assert len(grants) == 1, f"expected one PutObject grant to the log delivery service, got {after!r}"
    resources = _as_list(grants[0]["Resource"])
    assert resources and all(r.startswith(log_prefix) for r in resources), (
        f"the delivery grant should be scoped under {log_prefix!r}, got {resources!r}"
    )
    accounts = _as_list(grants[0].get("Condition", {}).get("StringEquals", {}).get("aws:SourceAccount", []))
    assert accounts == [ctx.account], (
        f"the delivery grant should be conditioned on this account as source, got {grants[0]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
