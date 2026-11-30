"""lifecycle-filter-with-two-bare-prefix-elements-rejected."""
from __future__ import annotations

import base64
import time
import zlib

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "lifecycle-filter-with-two-bare-prefix-elements-rejected"
GROUP = "lifecycle-filter"
SERVICES = ["s3"]

_EVENT = "before-sign.s3.PutBucketLifecycleConfiguration"


def _time_left(ctx) -> float:
    """Seconds left in the check's budget, or a default outside a runner's budget."""
    left = ctx.time_left()
    return 360.0 if left is None else left


def _config_xml(*prefixes: str) -> bytes:
    """One rule expiring objects after 7 days, its Filter listing ``prefixes``."""
    inner = "".join(f"<Prefix>{p}</Prefix>" for p in prefixes)
    return (
        '<LifecycleConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/">'
        f"<Rule><ID>expire-scratch</ID><Filter>{inner}</Filter><Status>Enabled</Status>"
        "<Expiration><Days>7</Days></Expiration></Rule></LifecycleConfiguration>"
    ).encode()


def _send_document(s3, bucket: str, document: bytes):
    """Send ``document`` as the request body, re-stamping its CRC32 so the payload stays valid."""

    def replace_body(request, **_):
        request.data = document
        digest = base64.b64encode(zlib.crc32(document).to_bytes(4, "big")).decode()
        # Assigning to the header map adds a second value; drop the computed one first.
        del request.headers["x-amz-checksum-crc32"]
        request.headers["x-amz-checksum-crc32"] = digest

    s3.meta.events.register(_EVENT, replace_body, unique_id=CHECK)
    try:
        stand_in = {"Rules": [{"ID": "stand-in", "Status": "Disabled", "Filter": {},
                               "Expiration": {"Days": 1}}]}
        return s3.put_bucket_lifecycle_configuration(Bucket=bucket, LifecycleConfiguration=stand_in)
    finally:
        s3.meta.events.unregister(_EVENT, unique_id=CHECK)


def _code_and_message(fn) -> tuple:
    """(Code, Message) of the ClientError ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _stored_prefix(ctx, s3, bucket: str, want: str) -> dict:
    """Read the configuration until its single rule filters on ``want``; changes propagate."""
    stop = time.monotonic() + min(120.0, max(_time_left(ctx) - 60.0, 15.0))
    while True:
        rules = s3.get_bucket_lifecycle_configuration(Bucket=bucket)["Rules"]
        if [r.get("Filter", {}).get("Prefix") for r in rules] == [want]:
            return rules[0]
        if time.monotonic() > stop:
            raise AssertionError(f"no single rule filtering on {want!r} appeared; read {rules!r}")
        time.sleep(2.0)


def _delete_bucket(s3, bucket: str) -> None:
    try:
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A lifecycle rule Filter holds at most one Prefix: a Filter with two Prefix elements is refused
    and the stored rule is unchanged, while the same rule with one Prefix is accepted.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_LifecycleRuleFilter.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-lcbare-")
    kwargs = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **kwargs)
    ctx.on_cleanup(lambda: _delete_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    first = _send_document(s3, bucket, _config_xml("scratch/"))
    assert first["ResponseMetadata"]["HTTPStatusCode"] == 200, f"one-Prefix put answered {first!r}"
    before = _stored_prefix(ctx, s3, bucket, "scratch/")
    assert before["Expiration"] == {"Days": 7}, f"stored rule's expiration is {before!r}"

    refused = _code_and_message(
        lambda: _send_document(s3, bucket, _config_xml("scratch/", "temp/")))
    assert refused == ("MalformedXML", "The XML you provided was not well-formed or did not "
                       "validate against our published schema"), (
        f"a Filter with two Prefix elements gave {refused!r}")
    unchanged = _stored_prefix(ctx, s3, bucket, "scratch/")
    assert unchanged == before, f"the refused put altered the rule: {before!r} -> {unchanged!r}"

    second = _send_document(s3, bucket, _config_xml("temp/"))
    assert second["ResponseMetadata"]["HTTPStatusCode"] == 200, f"restored put answered {second!r}"
    after = _stored_prefix(ctx, s3, bucket, "temp/")
    assert after["ID"] == "expire-scratch", f"after the one-Prefix put the rule reads {after!r}"

    s3.delete_bucket_lifecycle(Bucket=bucket)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
