"""lifecycle-filter-with-two-bare-tags-rejected-while-and-wrapped-tags-apply."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "lifecycle-filter-with-two-bare-tags-rejected-while-and-wrapped-tags-apply"
GROUP = "lifecycle-filter"
SERVICES = ["s3"]

_NS = "http://s3.amazonaws.com/doc/2006-03-01/"
_TAGS = (("tier", "cold"), ("owner", "batch"))
_SCHEMA_MESSAGE = (
    "The XML you provided was not well-formed or did not validate against our published schema"
)


def _tag_xml() -> str:
    return "".join(f"<Tag><Key>{k}</Key><Value>{v}</Value></Tag>" for k, v in _TAGS)


def _document(rule_id: str, filter_body: str) -> bytes:
    """A one-rule lifecycle document whose Filter holds ``filter_body`` verbatim."""
    return (
        f'<?xml version="1.0" encoding="UTF-8"?><LifecycleConfiguration xmlns="{_NS}"><Rule>'
        f"<ID>{rule_id}</ID><Filter>{filter_body}</Filter><Status>Enabled</Status>"
        "<Expiration><Days>3</Days></Expiration></Rule></LifecycleConfiguration>"
    ).encode()


def _put_document(s3, bucket: str, body: bytes) -> None:
    """PutBucketLifecycleConfiguration carrying ``body`` as the exact request document."""

    def swap_body(params, **_):
        params["body"] = body
        for header in list(params["headers"]):
            if header.lower() == "content-md5" or header.lower().startswith("x-amz-checksum-"):
                del params["headers"][header]

    event = "before-call.s3.PutBucketLifecycleConfiguration"
    s3.meta.events.register(event, swap_body, unique_id="lifecycle-document-swap")
    try:
        # The modelled rule is a placeholder; the handler replaces the serialized document.
        s3.put_bucket_lifecycle_configuration(
            Bucket=bucket,
            LifecycleConfiguration={
                "Rules": [{"ID": "x", "Status": "Enabled", "Filter": {}, "Expiration": {"Days": 1}}]
            },
        )
    finally:
        s3.meta.events.unregister(event, unique_id="lifecycle-document-swap")


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises instead."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError("the document was accepted; it should have been refused")


def _rules(s3, bucket: str):
    try:
        return s3.get_bucket_lifecycle_configuration(Bucket=bucket)["Rules"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchLifecycleConfiguration":
            return None
        raise


def _wait_budget(ctx, cap: float) -> float:
    left = ctx.time_left()
    return cap if left is None else max(20.0, min(cap, left - 45.0))


def _empty_and_delete(s3, bucket: str) -> None:
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for obj in page.get("Contents") or []:
                s3.delete_object(Bucket=bucket, Key=obj["Key"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """Two Tag elements placed directly in a lifecycle Filter are refused as MalformedXML; the
    same two tags wrapped in And are accepted and read back as one And predicate of both tags.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/intro-lifecycle-filters.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-lcbt-")
    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(lambda: _empty_and_delete(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    # The legal neighbour, sent through the same raw-document path as the refused one.
    _put_document(s3, bucket, _document("wrapped", f"<And>{_tag_xml()}</And>"))
    deadline = time.monotonic() + _wait_budget(ctx, 300.0)
    stored = _rules(s3, bucket)
    while not (stored and [r.get("ID") for r in stored] == ["wrapped"]):
        if time.monotonic() > deadline:
            raise AssertionError(f"the And-wrapped rule never became readable; last read {stored!r}")
        time.sleep(2)
        stored = _rules(s3, bucket)
    wrapped = stored[0]
    assert "Tag" not in wrapped["Filter"], f"two tags must not read back as a lone Tag: {wrapped!r}"
    got_tags = sorted((t["Key"], t["Value"]) for t in wrapped["Filter"]["And"]["Tags"])
    assert got_tags == sorted(_TAGS), f"the And predicate read back tags {got_tags!r}"
    assert wrapped["Filter"]["And"].get("Prefix") in (None, ""), (
        f"no prefix was sent, yet the And predicate reads {wrapped['Filter']['And']!r}"
    )

    code, message = _refusal(lambda: _put_document(s3, bucket, _document("bare", _tag_xml())))
    assert (code, message) == ("MalformedXML", _SCHEMA_MESSAGE), (
        f"two bare Tag elements in one Filter answered {(code, message)!r}"
    )

    after = _rules(s3, bucket)
    assert after == stored, f"the refused document changed the stored rules: {after!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
