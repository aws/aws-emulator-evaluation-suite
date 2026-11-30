"""lifecycle-and-filter-with-two-prefix-elements-rejected."""
from __future__ import annotations

import base64
import time
import zlib

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "lifecycle-and-filter-with-two-prefix-elements-rejected"
GROUP = "lifecycle-filter"
SERVICES = ["s3"]

_NS = "http://s3.amazonaws.com/doc/2006-03-01/"


def _time_left(ctx) -> float:
    """Seconds left in the check's budget, or a default outside a runner's budget."""
    left = ctx.time_left()
    return 360.0 if left is None else left


def _document(prefixes: list[str]) -> bytes:
    """A one-rule configuration whose Filter And holds ``prefixes`` and two tags."""
    prefix_xml = "".join(f"<Prefix>{p}</Prefix>" for p in prefixes)
    return (
        f'<LifecycleConfiguration xmlns="{_NS}"><Rule><ID>archive-reports</ID>'
        f"<Filter><And>{prefix_xml}"
        "<Tag><Key>team</Key><Value>finance</Value></Tag>"
        "<Tag><Key>stage</Key><Value>final</Value></Tag>"
        "</And></Filter><Status>Enabled</Status>"
        "<Expiration><Days>30</Days></Expiration></Rule></LifecycleConfiguration>"
    ).encode()


def _put_raw(s3, bucket: str, body: bytes):
    """PutBucketLifecycleConfiguration with ``body`` sent as written, its CRC32 header recomputed."""

    def swap(request, **_):
        request.data = body
        crc = zlib.crc32(body).to_bytes(4, "big")
        # The header map appends on assignment, so the SDK's own value is removed first.
        del request.headers["x-amz-checksum-crc32"]
        request.headers["x-amz-checksum-crc32"] = base64.b64encode(crc).decode()

    event = "before-sign.s3.PutBucketLifecycleConfiguration"
    s3.meta.events.register(event, swap, unique_id=CHECK)
    try:
        # The modelled placeholder is replaced byte for byte by ``body`` before signing.
        return s3.put_bucket_lifecycle_configuration(
            Bucket=bucket,
            LifecycleConfiguration={"Rules": [{"ID": "placeholder", "Status": "Disabled",
                                               "Filter": {"Prefix": ""},
                                               "Expiration": {"Days": 1}}]},
        )
    finally:
        s3.meta.events.unregister(event, unique_id=CHECK)


def _refusal(fn) -> tuple:
    """(Code, Message) of the ClientError ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _drop_bucket(s3, bucket: str) -> None:
    try:
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _rule(ctx, s3, bucket: str, prefix: str) -> dict:
    """The one stored rule, read until its And Prefix is ``prefix``; a new configuration propagates."""
    deadline = time.monotonic() + min(120.0, max(_time_left(ctx) - 60.0, 15.0))
    while True:
        rules = s3.get_bucket_lifecycle_configuration(Bucket=bucket)["Rules"]
        if len(rules) == 1 and rules[0].get("Filter", {}).get("And", {}).get("Prefix") == prefix:
            return rules[0]
        if time.monotonic() > deadline:
            raise AssertionError(f"expected one rule whose And Prefix is {prefix!r}, read {rules!r}")
        time.sleep(2.0)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A lifecycle Filter And takes one Prefix and any number of Tags: a second Prefix is refused as
    an invalid request and leaves the stored rule as it was.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/intro-lifecycle-filters.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-lcand-")
    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(lambda: _drop_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    # Positive control: one Prefix beside two Tags, sent through the same raw path.
    ok = _put_raw(s3, bucket, _document(["reports/"]))
    assert ok["ResponseMetadata"]["HTTPStatusCode"] == 200, f"control put answered {ok!r}"
    stored = _rule(ctx, s3, bucket, "reports/")
    and_op = stored["Filter"]["And"]
    tags_back = sorted((t["Key"], t["Value"]) for t in and_op.get("Tags") or [])
    assert tags_back == [("stage", "final"), ("team", "finance")], (
        f"control rule's And tags read back {tags_back!r}")

    got = _refusal(lambda: _put_raw(s3, bucket, _document(["reports/", "invoices/"])))
    assert got == ("InvalidRequest", "An And operator may only contain one 'Prefix'."), (
        f"an And filter with two Prefix elements gave {got!r}")

    after = _rule(ctx, s3, bucket, "reports/")
    assert after == stored, f"the refused put changed the stored rule: {stored!r} -> {after!r}"

    # The identical request with the second Prefix removed is accepted again.
    again = _put_raw(s3, bucket, _document(["invoices/"]))
    assert again["ResponseMetadata"]["HTTPStatusCode"] == 200, f"restored put answered {again!r}"
    final = _rule(ctx, s3, bucket, "invoices/")
    assert final["ID"] == "archive-reports", f"after the one-Prefix put the stored rule is {final!r}"

    s3.delete_bucket_lifecycle(Bucket=bucket)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
