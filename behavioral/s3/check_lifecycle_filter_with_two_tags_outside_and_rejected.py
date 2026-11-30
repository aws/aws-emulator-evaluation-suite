"""lifecycle-filter-with-two-tags-outside-and-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "lifecycle-filter-with-two-tags-outside-and-rejected"
GROUP = "lifecycle"
SERVICES = ["s3"]

_FIRST = {"Key": "retention", "Value": "short"}
_SECOND = {"Key": "owner", "Value": "billing"}
_SCHEMA_REFUSAL = (
    "MalformedXML",
    "The XML you provided was not well-formed or did not validate against our published schema",
)


def _make_bucket(ctx, s3) -> str:
    """A fresh bucket in the run region, deleted at the end."""
    name = ctx.unique_name("sim2real-lcand-")
    args = {"Bucket": name}
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**args)
    ctx.on_cleanup(lambda b=name: _drop_bucket(s3, b))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return name


def _drop_bucket(s3, bucket: str) -> None:
    """Delete the bucket; only its own absence counts as already done."""
    try:
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _refusal(call):
    """(code, message) of the refused call; an accepted call fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the request was accepted, expected a refusal: {answer!r}")


def _rules(s3, bucket: str, want_ids: list, budget_s: float):
    """The bucket's lifecycle rules once their IDs equal ``want_ids``; raises at the deadline."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            rules = s3.get_bucket_lifecycle_configuration(Bucket=bucket)["Rules"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchLifecycleConfiguration":
                raise
            rules = []
        if sorted(r["ID"] for r in rules) == sorted(want_ids):
            return rules
        if time.monotonic() > deadline:
            raise AssertionError(f"lifecycle rules are {rules!r}, expected IDs {want_ids!r}")
        time.sleep(2)


def _second_tag_beside_the_first(params, **_):
    """Rewrite the serialized Filter so a second Tag sits next to the first, with no And."""
    body = params["body"]
    body = body if isinstance(body, bytes) else body.encode()
    second = f"<Tag><Key>{_SECOND['Key']}</Key><Value>{_SECOND['Value']}</Value></Tag>".encode()
    assert body.count(b"</Tag></Filter>") == 1, f"unexpected serialized lifecycle body: {body!r}"
    params["body"] = body.replace(b"</Tag></Filter>", b"</Tag>" + second + b"</Filter>")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """A lifecycle Filter holding two Tag elements side by side is refused MalformedXML and leaves
    the stored configuration as it was; the same two tags wrapped in And are accepted.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/intro-lifecycle-filters.html
    """
    s3 = ctx.client("s3")
    bucket = _make_bucket(ctx, s3)
    budget = max(10.0, min(60.0, (ctx.time_left() or 120.0) / 4))

    wrapped = {
        "ID": "both-tags-wrapped",
        "Status": "Enabled",
        "Filter": {"And": {"Tags": [_FIRST, _SECOND]}},
        "Expiration": {"Days": 30},
    }
    s3.put_bucket_lifecycle_configuration(
        Bucket=bucket, LifecycleConfiguration={"Rules": [wrapped]}
    )
    stored = _rules(s3, bucket, ["both-tags-wrapped"], budget)
    got_tags = sorted((t["Key"], t["Value"]) for t in stored[0]["Filter"]["And"]["Tags"])
    want_tags = sorted((t["Key"], t["Value"]) for t in (_FIRST, _SECOND))
    assert got_tags == want_tags, f"the And filter stored tags {got_tags!r}, expected {want_tags!r}"

    bare = {
        "ID": "both-tags-bare",
        "Status": "Enabled",
        "Filter": {"Tag": _FIRST},
        "Expiration": {"Days": 30},
    }
    event = "before-call.s3.PutBucketLifecycleConfiguration"
    s3.meta.events.register_first(event, _second_tag_beside_the_first, unique_id=CHECK)
    try:
        got = _refusal(lambda: s3.put_bucket_lifecycle_configuration(
            Bucket=bucket, LifecycleConfiguration={"Rules": [bare]}
        ))
    finally:
        s3.meta.events.unregister(event, unique_id=CHECK)
    assert got == _SCHEMA_REFUSAL, (
        f"two Tag elements outside And answered {got!r}, expected {_SCHEMA_REFUSAL!r}"
    )

    after = _rules(s3, bucket, ["both-tags-wrapped"], budget)
    assert after == stored, f"the refused put changed the stored rules to {after!r} from {stored!r}"

    single = dict(bare, ID="one-tag-bare")
    s3.put_bucket_lifecycle_configuration(
        Bucket=bucket, LifecycleConfiguration={"Rules": [single]}
    )
    lone = _rules(s3, bucket, ["one-tag-bare"], budget)
    assert lone[0]["Filter"] == {"Tag": _FIRST}, (
        f"a lone Tag filter read back as {lone[0]['Filter']!r}, expected {{'Tag': {_FIRST!r}}}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
