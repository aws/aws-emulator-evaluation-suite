"""add-tags-new-key-past-the-fifty-tag-limit-rejected-while-overwrite-succeeds."""

from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "add-tags-new-key-past-the-fifty-tag-limit-rejected-while-overwrite-succeeds"
GROUP = "tags"
SERVICES = ["cloudtrail"]

_LIMIT = 50
_LIMIT_MESSAGE = f"The resultant tag set must not have more than {_LIMIT} user tags."
_READ_BUDGET_S = 60.0


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises, naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code", ""), err.get("Message", "")
    raise AssertionError(f"the call was expected to be refused but succeeded: {result!r}")


def _empty_bucket(s3, bucket: str) -> None:
    """Delete every object version left in the bucket, then the bucket itself."""
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        doomed = [
            {"Key": v["Key"], "VersionId": v["VersionId"]}
            for v in page.get("Versions", []) + page.get("DeleteMarkers", [])
        ]
        if doomed:
            errors = s3.delete_objects(Bucket=bucket, Delete={"Objects": doomed}).get("Errors")
            if errors:
                raise AssertionError(f"objects survived the bucket purge: {errors[:3]!r}")
    s3.delete_bucket(Bucket=bucket)


def _log_bucket(ctx, s3) -> str:
    """A bucket of the check's own whose policy lets CloudTrail write this account's logs."""
    bucket = ctx.unique_name("sim2real-ct-tagcap-").lower()
    params = {"Bucket": bucket}
    # S3 refuses a LocationConstraint naming us-east-1, its default Region.
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(_teardown(lambda b=bucket: _empty_bucket(s3, b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    statements = [
        {
            "Sid": "TrailAclRead",
            "Effect": "Allow",
            "Principal": {"Service": "cloudtrail.amazonaws.com"},
            "Action": "s3:GetBucketAcl",
            "Resource": f"arn:aws:s3:::{bucket}",
        },
        {
            "Sid": "TrailLogWrite",
            "Effect": "Allow",
            "Principal": {"Service": "cloudtrail.amazonaws.com"},
            "Action": "s3:PutObject",
            "Resource": f"arn:aws:s3:::{bucket}/AWSLogs/{ctx.account}/*",
            "Condition": {"StringEquals": {"s3:x-amz-acl": "bucket-owner-full-control"}},
        },
    ]
    s3.put_bucket_policy(
        Bucket=bucket, Policy=json.dumps({"Version": "2012-10-17", "Statement": statements})
    )
    return bucket


def _trail_tags(ct, arn: str) -> dict:
    """The trail's tags as a key -> value map, read through ListTags."""
    listed = ct.list_tags(ResourceIdList=[arn])["ResourceTagList"]
    assert [entry["ResourceId"] for entry in listed] == [arn], (
        f"ListTags answered for {len(listed)} resource(s), not only the trail asked for"
    )
    return {t["Key"]: t.get("Value") for t in listed[0].get("TagsList", [])}


def _tags_become(ct, arn: str, expected: dict) -> dict:
    """Poll ListTags until it shows ``expected``; raise with the last read if it never does."""
    deadline = time.monotonic() + _READ_BUDGET_S
    while True:
        seen = _trail_tags(ct, arn)
        if seen == expected:
            return seen
        if time.monotonic() > deadline:
            missing = sorted(set(expected.items()) - set(seen.items()))
            extra = sorted(set(seen.items()) - set(expected.items()))
            raise AssertionError(
                f"ListTags never showed the expected {len(expected)} tags; it holds {len(seen)}, "
                f"missing {missing[:5]!r}, unexpected {extra[:5]!r}"
            )
        time.sleep(2.0)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """At 50 tags, AddTags overwriting an existing key succeeds while a new key is refused with
    TagsLimitExceededException and nothing in that request is applied; freeing a key admits it.

    Reference: https://docs.aws.amazon.com/awscloudtrail/latest/APIReference/API_AddTags.html
    """
    ct = ctx.client("cloudtrail")
    s3 = ctx.client("s3")
    bucket = _log_bucket(ctx, s3)
    trail = ctx.unique_name("sim2real-ct-tagcap-")
    created = ct.create_trail(Name=trail, S3BucketName=bucket)
    ctx.on_cleanup(_teardown(lambda n=trail: ct.delete_trail(Name=n), "TrailNotFoundException"))
    arn = created["TrailARN"]
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:cloudtrail:{re.escape(ctx.region)}:{ctx.account}:trail/{re.escape(trail)}",
        arn,
    ), f"CreateTrail returned a TrailARN of an unexpected form: {arn!r}"

    # Exactly the limit, in one request, is accepted.
    full = {f"slot-{i:02d}": f"first-{i:02d}" for i in range(_LIMIT)}
    ct.add_tags(ResourceId=arn, TagsList=[{"Key": k, "Value": v} for k, v in full.items()])
    _tags_become(ct, arn, full)

    # Overwriting a key the trail already holds does not grow the set, so the limit does not bite.
    full["slot-07"] = "second-07"
    ct.add_tags(ResourceId=arn, TagsList=[{"Key": "slot-07", "Value": "second-07"}])
    _tags_become(ct, arn, full)

    # A key the trail does not hold would make 51 tags.
    got = _refusal(
        lambda: ct.add_tags(ResourceId=arn, TagsList=[{"Key": "slot-50", "Value": "extra"}])
    )
    assert got == ("TagsLimitExceededException", _LIMIT_MESSAGE), (
        f"a 51st key was answered {got!r}, expected TagsLimitExceededException / {_LIMIT_MESSAGE!r}"
    )

    # An overwrite riding in the same request as the new key is not applied either.
    got = _refusal(
        lambda: ct.add_tags(
            ResourceId=arn,
            TagsList=[{"Key": "slot-07", "Value": "third-07"}, {"Key": "slot-50", "Value": "extra"}],
        )
    )
    assert got == ("TagsLimitExceededException", _LIMIT_MESSAGE), (
        f"an overwrite plus a 51st key was answered {got!r}, expected TagsLimitExceededException"
    )
    after_refusals = _trail_tags(ct, arn)
    assert after_refusals == full, (
        f"the refused requests changed the tags: slot-07={after_refusals.get('slot-07')!r}, "
        f"slot-50 present={'slot-50' in after_refusals}, count={len(after_refusals)}"
    )

    # Removing one key frees a slot, and the identical new-key request now succeeds.
    ct.remove_tags(ResourceId=arn, TagsList=[{"Key": "slot-00"}])
    del full["slot-00"]
    _tags_become(ct, arn, full)
    ct.add_tags(ResourceId=arn, TagsList=[{"Key": "slot-50", "Value": "extra"}])
    full["slot-50"] = "extra"
    final = _tags_become(ct, arn, full)
    assert len(final) == _LIMIT, f"the trail ends with {len(final)} tags, expected {_LIMIT}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
