"""topic-notification-without-event-types-rejected."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "topic-notification-without-event-types-rejected"
GROUP = "notifications"
SERVICES = ["s3"]


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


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


def _topics(s3, bucket):
    return s3.get_bucket_notification_configuration(Bucket=bucket).get("TopicConfigurations", [])


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """A bucket notification to an SNS topic names the topic ARN and at least one event type:
    such a configuration is stored, one without event types is refused and changes nothing.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/ways-to-add-notification-config-to-bucket.html
    """
    s3 = ctx.client("s3")
    sns = ctx.client("sns")
    bucket = ctx.unique_name("sim2real-ntopic-")
    topic_arn = sns.create_topic(
        Name=ctx.unique_name("sim2real-ntopic-"), Tags=[{"Key": "sim2real", "Value": CHECK}]
    )["TopicArn"]
    # Registered before the bucket so the topic outlives the configuration that names it.
    ctx.on_cleanup(_teardown(lambda: sns.delete_topic(TopicArn=topic_arn), "NotFound"))
    policy = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "s3.amazonaws.com"},
            "Action": "SNS:Publish",
            "Resource": topic_arn,
            "Condition": {
                "ArnLike": {"aws:SourceArn": f"arn:aws:s3:::{bucket}"},
                "StringEquals": {"aws:SourceAccount": ctx.account},
            },
        }],
    }
    sns.set_topic_attributes(
        TopicArn=topic_arn, AttributeName="Policy", AttributeValue=json.dumps(policy)
    )

    kwargs = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    s3.put_bucket_notification_configuration(
        Bucket=bucket,
        NotificationConfiguration={"TopicConfigurations": [
            {"Id": "on-create", "TopicArn": topic_arn, "Events": ["s3:ObjectCreated:*"]},
        ]},
    )
    stored = _topics(s3, bucket)
    shape = [(t["Id"], t["TopicArn"] == topic_arn, t["Events"]) for t in stored]
    assert shape == [("on-create", True, ["s3:ObjectCreated:*"])], (
        f"the topic configuration read back as {stored!r}"
    )

    got = _refusal(lambda: s3.put_bucket_notification_configuration(
        Bucket=bucket,
        NotificationConfiguration={"TopicConfigurations": [
            {"Id": "on-remove", "TopicArn": topic_arn, "Events": []},
        ]},
    ))
    want = (
        "MalformedXML",
        "The XML you provided was not well-formed or did not validate against our published schema",
    )
    assert got == want, f"a topic configuration with no event types gave {got!r}, expected {want!r}"
    after = [(t["Id"], t["Events"]) for t in _topics(s3, bucket)]
    assert after == [("on-create", ["s3:ObjectCreated:*"])], (
        f"the refused configuration changed the stored one: {after!r}"
    )

    s3.put_bucket_notification_configuration(
        Bucket=bucket,
        NotificationConfiguration={"TopicConfigurations": [
            {"Id": "on-remove", "TopicArn": topic_arn, "Events": ["s3:ObjectRemoved:Delete"]},
        ]},
    )
    final = [(t["Id"], t["Events"]) for t in _topics(s3, bucket)]
    assert final == [("on-remove", ["s3:ObjectRemoved:Delete"])], (
        f"the configuration with one event type did not replace the stored one: {final!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
