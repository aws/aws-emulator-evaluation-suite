"""advanced-event-selector-signer-profile-arn-wildcard-rejected."""
from __future__ import annotations

import json
import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "advanced-event-selector-signer-profile-arn-wildcard-rejected"
GROUP = "data-events"
SERVICES = ["cloudtrail", "signer"]

_PROFILE_TYPE = "AWS::Signer::SigningProfile"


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


def _drop_bucket(s3, bucket: str) -> None:
    """Delete every object (CloudTrail writes a probe object at trail creation), then the bucket."""
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _trail_bucket_policy(bucket: str, trail_arn: str, account: str) -> str:
    source = {"aws:SourceArn": trail_arn}
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Sid": "TrailAclCheck", "Effect": "Allow",
             "Principal": {"Service": "cloudtrail.amazonaws.com"},
             "Action": "s3:GetBucketAcl", "Resource": f"arn:aws:s3:::{bucket}",
             "Condition": {"StringEquals": source}},
            {"Sid": "TrailWrite", "Effect": "Allow",
             "Principal": {"Service": "cloudtrail.amazonaws.com"},
             "Action": "s3:PutObject", "Resource": f"arn:aws:s3:::{bucket}/AWSLogs/{account}/*",
             "Condition": {"StringEquals": {**source, "s3:x-amz-acl": "bucket-owner-full-control"}}},
        ],
    })


def _profile_selectors(arn_value: str) -> list:
    return [{
        "Name": "signer-profile-activity",
        "FieldSelectors": [
            {"Field": "eventCategory", "Equals": ["Data"]},
            {"Field": "resources.type", "Equals": [_PROFILE_TYPE]},
            {"Field": "resources.ARN", "Equals": [arn_value]},
        ],
    }]


def _arn_values(ct, trail: str) -> list:
    selectors = ct.get_event_selectors(TrailName=trail).get("AdvancedEventSelectors", [])
    return [
        value
        for sel in selectors
        for field in sel["FieldSelectors"] if field["Field"] == "resources.ARN"
        for value in field.get("Equals", [])
    ]


def _error(fn):
    """``(code, message)`` of the refusal ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A trail's data-event selector takes a signing profile's exact ARN, but a `*` wildcard in
    that ARN is refused as not an ARN and leaves the stored selector unchanged.
    """
    s3 = ctx.client("s3")
    ct = ctx.client("cloudtrail")
    signer = ctx.client("signer")

    bucket = ctx.unique_name("sim2real-xsvc-trail-").lower()
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket,
                         CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_teardown(lambda: _drop_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    trail = ctx.unique_name("sim2real-xsvc-trail-")
    trail_arn = f"arn:aws:cloudtrail:{ctx.region}:{ctx.account}:trail/{trail}"
    s3.put_bucket_policy(Bucket=bucket, Policy=_trail_bucket_policy(bucket, trail_arn, ctx.account))
    created = ct.create_trail(Name=trail, S3BucketName=bucket,
                              TagsList=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: ct.delete_trail(Name=trail), "TrailNotFoundException"))
    assert created["TrailARN"] == trail_arn, f"trail ARN is {created['TrailARN']!r}"

    profile = ctx.unique_name("sim2real_xsvc_audit_").replace("-", "_")
    profile_arn = signer.put_signing_profile(
        profileName=profile, platformId="AWSLambda-SHA384-ECDSA", tags={"sim2real": CHECK}
    )["arn"]
    ctx.on_cleanup(_teardown(lambda: signer.cancel_signing_profile(profileName=profile),
                             "ResourceNotFoundException"))
    assert re.fullmatch(
        rf"arn:aws:signer:{re.escape(ctx.region)}:{ctx.account}:/signing-profiles/{re.escape(profile)}",
        profile_arn,
    ), f"signing profile ARN is {profile_arn!r}"
    read = signer.get_signing_profile(profileName=profile)
    assert read["arn"] == profile_arn, f"profile reads back as {read['arn']!r}"

    ct.put_event_selectors(TrailName=trail, AdvancedEventSelectors=_profile_selectors(profile_arn))
    stored = _arn_values(ct, trail)
    assert stored == [profile_arn], f"the trail stored resources.ARN values {stored!r}"

    wildcard = profile_arn.rsplit("/", 1)[0] + "/*"
    code, message = _error(lambda: ct.put_event_selectors(
        TrailName=trail, AdvancedEventSelectors=_profile_selectors(wildcard)))
    assert code == "InvalidEventSelectorsException", f"a wildcard ARN selector gave {code!r}"
    assert message == (
        "One or more resources.ARN values are not valid ARNs. "
        "Verify that the ARNs are properly formatted."
    ), f"message was {message!r}"
    after = _arn_values(ct, trail)
    assert after == [profile_arn], f"after the refusal the trail stores {after!r}"

    again = ct.put_event_selectors(TrailName=trail,
                                   AdvancedEventSelectors=_profile_selectors(profile_arn))
    echoed = [f for s in again["AdvancedEventSelectors"] for f in s["FieldSelectors"]
              if f["Field"] == "resources.ARN"]
    assert echoed == [{"Field": "resources.ARN", "Equals": [profile_arn]}], (
        f"re-applying the exact ARN echoed {echoed!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
