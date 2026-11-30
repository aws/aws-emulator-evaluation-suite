"""create-trail-topic-without-cloudtrail-publish-policy-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-trail-topic-without-cloudtrail-publish-policy-rejected"
GROUP = "trail-notifications"
SERVICES = ["cloudtrail", "sns"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the refusal ``fn`` raises; an acceptance raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _empty_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        doomed = [
            {"Key": o["Key"], "VersionId": o["VersionId"]}
            for o in page.get("Versions", []) + page.get("DeleteMarkers", [])
        ]
        if doomed:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": doomed})


def _delete_bucket(s3, bucket: str) -> None:
    _empty_bucket(s3, bucket)
    s3.delete_bucket(Bucket=bucket)


def _topic_statements(sns, topic_arn: str) -> list[dict]:
    policy = sns.get_topic_attributes(TopicArn=topic_arn)["Attributes"]["Policy"]
    return json.loads(policy)["Statement"]


@tags(
    "axis:rejection",
    "cap:c7",
    "concern:negative-classes",
    "plane:control",
)
def run(ctx) -> None:
    """CreateTrail naming a topic whose policy does not let CloudTrail publish is refused and no
    trail exists; once the topic policy grants cloudtrail.amazonaws.com SNS:Publish, the
    identical call creates the trail bound to that topic.

    Reference: https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-permissions-for-sns-notifications.html
    """
    ct = ctx.client("cloudtrail")
    s3 = ctx.client("s3")
    sns = ctx.client("sns")
    base = ctx.unique_name("sim2real-xsvc-ctsns-")
    trail = base
    bucket = base
    trail_arn = f"arn:aws:cloudtrail:{ctx.region}:{ctx.account}:trail/{trail}"

    create = {"Bucket": bucket}
    # us-east-1 is the one Region where CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda: _delete_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_bucket_policy(
        Bucket=bucket,
        Policy=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Principal": {"Service": "cloudtrail.amazonaws.com"},
                        "Action": "s3:GetBucketAcl",
                        "Resource": f"arn:aws:s3:::{bucket}",
                        "Condition": {"StringEquals": {"aws:SourceArn": trail_arn}},
                    },
                    {
                        "Effect": "Allow",
                        "Principal": {"Service": "cloudtrail.amazonaws.com"},
                        "Action": "s3:PutObject",
                        "Resource": f"arn:aws:s3:::{bucket}/AWSLogs/{ctx.account}/*",
                        "Condition": {
                            "StringEquals": {
                                "s3:x-amz-acl": "bucket-owner-full-control",
                                "aws:SourceArn": trail_arn,
                            }
                        },
                    },
                ],
            }
        ),
    )

    topic_arn = sns.create_topic(Name=base, Tags=[{"Key": "sim2real", "Value": CHECK}])["TopicArn"]
    ctx.on_cleanup(_teardown(lambda: sns.delete_topic(TopicArn=topic_arn), "NotFound"))
    default_statements = _topic_statements(sns, topic_arn)
    principals = [st.get("Principal") for st in default_statements]
    assert {"Service": "cloudtrail.amazonaws.com"} not in principals, (
        f"a new topic's default policy already names CloudTrail: {principals!r}"
    )

    def create_trail():
        return ct.create_trail(
            Name=trail,
            S3BucketName=bucket,
            SnsTopicName=topic_arn,
            TagsList=[{"Key": "sim2real", "Value": CHECK}],
        )

    # The one broken thing: the topic's policy has no statement for CloudTrail.
    try:
        accepted = create_trail()
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    else:
        ctx.on_cleanup(_teardown(lambda: ct.delete_trail(Name=trail), "TrailNotFoundException"))
        raise AssertionError(f"CreateTrail accepted a topic CloudTrail may not publish to: {accepted!r}")
    assert got == (
        "InsufficientSnsTopicPolicyException",
        "SNS Topic does not exist or the topic policy is incorrect!",
    ), (
        f"CreateTrail with a topic CloudTrail may not publish to was refused with {got!r}"
    )
    absent = _refusal(lambda: ct.get_trail(Name=trail))
    assert absent[0] == "TrailNotFoundException" and trail in absent[1], (
        f"after the refused CreateTrail, GetTrail answered {absent!r}"
    )

    # Restore: grant CloudTrail SNS:Publish on this topic for this trail only.
    grant = {
        "Sid": "TrailMayPublish",
        "Effect": "Allow",
        "Principal": {"Service": "cloudtrail.amazonaws.com"},
        "Action": "SNS:Publish",
        "Resource": topic_arn,
        "Condition": {"StringEquals": {"aws:SourceArn": trail_arn}},
    }
    sns.set_topic_attributes(
        TopicArn=topic_arn,
        AttributeName="Policy",
        AttributeValue=json.dumps(
            {"Version": "2012-10-17", "Statement": default_statements + [grant]}
        ),
    )

    # A topic policy change can take a few seconds to reach CloudTrail's own check.
    delay = 2.0
    for attempt in range(10):
        try:
            created = create_trail()
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code != "InsufficientSnsTopicPolicyException" or attempt == 9:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 16.0)
    ctx.on_cleanup(_teardown(lambda: ct.delete_trail(Name=trail), "TrailNotFoundException"))
    assert created["TrailARN"] == trail_arn, (
        f"CreateTrail returned TrailARN {created['TrailARN']!r}, expected {trail_arn!r}"
    )

    read = ct.get_trail(Name=trail)["Trail"]
    seen = (read.get("SnsTopicARN"), read.get("S3BucketName"))
    assert seen == (topic_arn, bucket), (
        f"GetTrail reports topic and bucket {seen!r}, expected ({topic_arn!r}, {bucket!r})"
    )
    status = ct.get_trail_status(Name=trail)
    assert status["IsLogging"] is False, (
        f"a trail that was never started reports IsLogging {status['IsLogging']!r}"
    )

    ct.delete_trail(Name=trail)
    after = _refusal(lambda: ct.get_trail(Name=trail))
    assert after[0] == "TrailNotFoundException" and trail in after[1], (
        f"GetTrail on the deleted trail answered {after!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
