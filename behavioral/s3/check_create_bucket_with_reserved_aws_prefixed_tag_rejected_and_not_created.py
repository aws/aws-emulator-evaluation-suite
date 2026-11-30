"""create-bucket-with-reserved-aws-prefixed-tag-rejected-and-not-created."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-bucket-with-reserved-aws-prefixed-tag-rejected-and-not-created"
GROUP = "bucket-tagging"
SERVICES = ["s3"]

_RESERVED_MESSAGE = (
    'User-defined tag keys can\'t start with "aws:". This prefix is reserved for system tags. '
    'Remove "aws:" from your tag keys and try again.'
)


def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _refusal(fn):
    """(Code, Message) of the ClientError ``fn`` raises; a call that succeeds fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but succeeded: {answer!r}")


def _drop_bucket(s3, bucket: str) -> None:
    """Delete ``bucket`` if it exists; only NoSuchBucket counts as already gone."""
    try:
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _create(ctx, s3, bucket: str, tag_set: list):
    config = {"Tags": tag_set}
    # us-east-1 is the one Region that takes no LocationConstraint.
    if ctx.region != "us-east-1":
        config["LocationConstraint"] = ctx.region
    return s3.create_bucket(Bucket=bucket, CreateBucketConfiguration=config)


def _head_code(s3, bucket: str) -> str:
    """'200' when HeadBucket answers, else the status code it is refused with."""
    try:
        s3.head_bucket(Bucket=bucket)
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    return "200"


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateBucket whose Tags hold an aws:-prefixed key is refused with InvalidTag and creates no
    bucket, while the same request with that key unprefixed creates the bucket carrying its tags.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_CreateBucket.html
    """
    s3 = ctx.client("s3")

    control = ctx.unique_name("sim2real-cbtag-ok-")
    legal = [{"Key": "sim2real", "Value": CHECK}, {"Key": "costcenter", "Value": "1234"}]
    _create(ctx, s3, control, legal)
    ctx.on_cleanup(lambda: _drop_bucket(s3, control))
    deadline = time.monotonic() + max(20.0, min(90.0, _time_left(ctx) - 60.0))
    while True:
        try:
            seen = {t["Key"]: t["Value"] for t in s3.get_bucket_tagging(Bucket=control)["TagSet"]}
        except ClientError as exc:
            seen = {"<error>": exc.response["Error"]["Code"]}
        if seen == {"sim2real": CHECK, "costcenter": "1234"} or time.monotonic() > deadline:
            break
        time.sleep(1.0)
    assert seen == {"sim2real": CHECK, "costcenter": "1234"}, (
        f"the control bucket should carry the tags it was created with; read {seen!r}"
    )

    refused = ctx.unique_name("sim2real-cbtag-no-")
    # Registered first so a wrongly accepted create is still deleted.
    ctx.on_cleanup(lambda: _drop_bucket(s3, refused))
    reserved = [{"Key": "sim2real", "Value": CHECK}, {"Key": "aws:costcenter", "Value": "1234"}]
    got = _refusal(lambda: _create(ctx, s3, refused, reserved))
    assert got == ("InvalidTag", _RESERVED_MESSAGE), (
        f"CreateBucket with an aws:-prefixed tag key should be refused with "
        f"('InvalidTag', {_RESERVED_MESSAGE!r}); got {got!r}"
    )

    head = _head_code(s3, refused)
    assert head == "404", f"the refused create must leave no bucket; HeadBucket answered {head!r}"
    names = [
        b["Name"]
        for page in s3.get_paginator("list_buckets").paginate(Prefix=refused)
        for b in page.get("Buckets", [])
    ]
    assert refused not in names, f"ListBuckets lists the refused bucket among {names!r}"

    _create(ctx, s3, refused, legal)
    deadline = time.monotonic() + max(20.0, min(90.0, _time_left(ctx) - 60.0))
    while True:
        head = _head_code(s3, refused)
        if head == "200" or time.monotonic() > deadline:
            break
        time.sleep(1.0)
    assert head == "200", (
        f"the refused name, created again with only legal tags, should exist; HeadBucket {head!r}"
    )
    while True:
        try:
            kept = {t["Key"]: t["Value"] for t in s3.get_bucket_tagging(Bucket=refused)["TagSet"]}
        except ClientError as exc:
            kept = {"<error>": exc.response["Error"]["Code"]}
        if kept == {"sim2real": CHECK, "costcenter": "1234"} or time.monotonic() > deadline:
            break
        time.sleep(1.0)
    assert kept == {"sim2real": CHECK, "costcenter": "1234"}, (
        f"the refused name, created again, should carry its legal tags; read {kept!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
