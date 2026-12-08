"""put-event-selectors-outside-home-region-rejected."""

from __future__ import annotations

import json
import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-event-selectors-outside-home-region-rejected"
GROUP = "negative-classes"
SERVICES = ["cloudtrail"]

_LABEL = [{"Key": "sim2real", "Value": "put-event-selectors-outside-home-region"}]
_REGION = re.compile(r"[a-z]{2}(?:-[a-z]+)+-\d+")
_HOME_REFUSAL = "This operation is not supported in <region>. Try the operation again in your home region, <region>."


def _refusal(fn):
    """(Error.Code, Error.Message) of the ClientError ``fn`` raises; a success raises instead."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    """Delete every object CloudTrail wrote into ``bucket``, then the bucket."""
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if keys:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": keys, "Quiet": True})
    s3.delete_bucket(Bucket=bucket)


def _stop_and_delete_trail(trail, name: str) -> None:
    trail.stop_logging(Name=name)
    trail.delete_trail(Name=name)


def _masked(message):
    """``message`` with every Region name replaced by ``<region>``, and the Regions it named."""
    return _REGION.sub("<region>", message or ""), _REGION.findall(message or "")


def _selector_kinds(answer) -> list:
    return [(s.get("ReadWriteType"), s.get("IncludeManagementEvents")) for s in answer.get("EventSelectors", [])]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """PutEventSelectors on a single-Region trail is refused with InvalidHomeRegion when it is
    sent to either of two Regions other than the trail's home Region, the refusal names both
    Regions, nothing is stored, and the identical call sent to the home Region succeeds.
    """
    home = ctx.region
    aways = [r for r in ("us-east-1", "us-east-2", "us-west-2") if r != home][:2]
    s3 = ctx.client("s3")
    trail = ctx.client("cloudtrail")

    bucket = ctx.unique_name("sim2real-behav-ct-home-")
    name = ctx.unique_name("sim2real-behav-ct-home-")
    trail_arn = f"arn:aws:cloudtrail:{home}:{ctx.account}:trail/{name}"

    create = {"Bucket": bucket}
    if home != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": home}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": _LABEL})
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "TrailReadsAcl",
                "Effect": "Allow",
                "Principal": {"Service": "cloudtrail.amazonaws.com"},
                "Action": "s3:GetBucketAcl",
                "Resource": f"arn:aws:s3:::{bucket}",
                "Condition": {"StringEquals": {"aws:SourceArn": trail_arn}},
            },
            {
                "Sid": "TrailWritesLogs",
                "Effect": "Allow",
                "Principal": {"Service": "cloudtrail.amazonaws.com"},
                "Action": "s3:PutObject",
                "Resource": f"arn:aws:s3:::{bucket}/AWSLogs/{ctx.account}/*",
                "Condition": {
                    "StringEquals": {"aws:SourceArn": trail_arn, "s3:x-amz-acl": "bucket-owner-full-control"}
                },
            },
        ],
    }
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps(policy))

    created = trail.create_trail(Name=name, S3BucketName=bucket, IsMultiRegionTrail=False, TagsList=_LABEL)
    ctx.on_cleanup(_teardown(lambda: _stop_and_delete_trail(trail, name), "TrailNotFoundException"))
    assert created["TrailARN"] == trail_arn, f"CreateTrail returned TrailARN {created['TrailARN']!r}, expected {trail_arn!r}"
    assert created["IsMultiRegionTrail"] is False, f"the trail was created multi-Region: {created!r}"

    write_only = [{"ReadWriteType": "WriteOnly", "IncludeManagementEvents": True}]
    read_only = [{"ReadWriteType": "ReadOnly", "IncludeManagementEvents": True}]

    first = trail.put_event_selectors(TrailName=trail_arn, EventSelectors=write_only)
    assert first["TrailARN"] == trail_arn, f"home-Region PutEventSelectors named {first['TrailARN']!r}"
    assert _selector_kinds(first) == [("WriteOnly", True)], f"home-Region PutEventSelectors stored {first!r}"

    for away in aways:
        trail_away = ctx.client("cloudtrail", region=away)
        code, message = _refusal(
            lambda c=trail_away: c.put_event_selectors(TrailName=trail_arn, EventSelectors=read_only)
        )
        template, named = _masked(message)
        assert (code, template) == ("InvalidHomeRegionException", _HOME_REFUSAL), (
            f"PutEventSelectors sent to {away} for a trail homed in {home} answered {(code, message)!r}"
        )
        assert away in named and home in named, (
            f"the refusal from {away} named the Regions {named!r}, expected {away!r} and home {home!r}"
        )

        after_refusal = trail.get_event_selectors(TrailName=name)
        assert _selector_kinds(after_refusal) == [("WriteOnly", True)], (
            f"the refused call from {away} changed the trail's selectors: {after_refusal!r}"
        )

    second = trail.put_event_selectors(TrailName=trail_arn, EventSelectors=read_only)
    assert _selector_kinds(second) == [("ReadOnly", True)], f"the identical call at home stored {second!r}"
    final = trail.get_event_selectors(TrailName=name)
    assert final["TrailARN"] == trail_arn, f"GetEventSelectors named {final['TrailARN']!r}"
    assert _selector_kinds(final) == [("ReadOnly", True)], f"the home-Region call was not stored: {final!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
