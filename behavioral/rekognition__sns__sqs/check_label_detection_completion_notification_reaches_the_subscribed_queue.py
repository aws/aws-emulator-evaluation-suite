"""label-detection-completion-notification-reaches-the-subscribed-queue."""
from __future__ import annotations

import json
import re
import subprocess
import tempfile
import time
from pathlib import Path

from botocore.exceptions import ClientError

from behavioral_harness import tags
from fidelity_tests_runner import require_tools

CHECK = "label-detection-completion-notification-reaches-the-subscribed-queue"
GROUP = "eventing"
SERVICES = ["rekognition", "sns", "sqs"]

_CLIP = "media/pattern.mp4"
_JOB_ID = re.compile(r"[A-Za-z0-9_-]{1,64}")


def _clip() -> bytes:
    """Four seconds of the ffmpeg test pattern as a 320x240 H.264 MP4."""
    with tempfile.TemporaryDirectory() as tmp:
        target = Path(tmp) / "pattern.mp4"
        made = subprocess.run(
            ["ffmpeg", "-hide_banner", "-loglevel", "error", "-y", "-f", "lavfi",
             "-i", "testsrc2=size=320x240:rate=12:duration=4", "-c:v", "libx264",
             "-pix_fmt", "yuv420p", str(target)],
            capture_output=True, text=True, timeout=120,
        )
        assert made.returncode == 0, f"ffmpeg failed to encode the clip: {made.stderr[-300:]!r}"
        return target.read_bytes()


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _clear_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        listed = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if listed:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": listed})
    s3.delete_bucket(Bucket=bucket)


def _drop_role(iam, role: str) -> None:
    for name in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=name)
    iam.delete_role(RoleName=role)


def _settle_job(ctx, rek, job_id: str) -> None:
    """Wait for the job to finish so its publishing role and topic outlive it."""
    deadline = time.monotonic() + min(300.0, max(10.0, (ctx.time_left() or 600.0) / 2))
    while time.monotonic() < deadline:
        if rek.get_label_detection(JobId=job_id, MaxResults=1)["JobStatus"] != "IN_PROGRESS":
            return
        time.sleep(2)
    raise AssertionError(f"label detection job still IN_PROGRESS at teardown (id length {len(job_id)})")


def _notifications(sqs, queue_url: str, wait_s: float, settle_s: float) -> list[dict]:
    """Drain the queue until ``settle_s`` seconds after the first message, within ``wait_s``;
    each item is the SNS envelope and its payload."""
    got: list[dict] = []
    settled = False
    deadline = time.monotonic() + wait_s
    while time.monotonic() < deadline:
        batch = sqs.receive_message(QueueUrl=queue_url, MaxNumberOfMessages=10,
                                    WaitTimeSeconds=10).get("Messages", [])
        for m in batch:
            envelope = json.loads(m["Body"])
            got.append({"sns_id": envelope["MessageId"], "topic": envelope["TopicArn"],
                        "payload": json.loads(envelope["Message"])})
            sqs.delete_message(QueueUrl=queue_url, ReceiptHandle=m["ReceiptHandle"])
        if got and not settled:
            deadline = min(deadline, time.monotonic() + settle_s)
            settled = True
    return got


@tags("axis:happy-path", "cap:c4", "concern:data-plane", "concern:eventing", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A stored-video label job with a NotificationChannel publishes one completion payload to
    the SNS topic, which reaches a subscribed queue naming the job, its tag, video and status.

    Reference: https://docs.aws.amazon.com/rekognition/latest/dg/video-notification-payload.html
    """
    require_tools("ffmpeg")
    s3 = ctx.client("s3")
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")
    iam = ctx.client("iam")
    rek = ctx.client("rekognition")
    bucket = ctx.unique_name("sim2real-xsvc-reknote-").lower()
    topic_name = ctx.unique_name("sim2real-xsvc-reknote-")
    queue_name = ctx.unique_name("sim2real-xsvc-reknote-")
    role_name = ctx.unique_name("sim2real-xsvc-reknote-")[:64]
    job_tag = ctx.unique_name("labels-")[:64]

    topic_arn = sns.create_topic(Name=topic_name, Tags=[{"Key": "sim2real", "Value": CHECK}])["TopicArn"]
    ctx.on_cleanup(_teardown(lambda t=topic_arn: sns.delete_topic(TopicArn=t), "NotFound"))
    partition = topic_arn.split(":")[1]
    assert topic_arn == f"arn:{partition}:sns:{ctx.region}:{ctx.account}:{topic_name}", (
        f"CreateTopic returned an ARN of an unexpected form for {topic_name!r}"
    )

    queue_url = sqs.create_queue(QueueName=queue_name, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=queue_url: sqs.delete_queue(QueueUrl=u),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(QueueUrl=queue_url, AttributeNames=["QueueArn"])[
        "Attributes"]["QueueArn"]
    sqs.set_queue_attributes(QueueUrl=queue_url, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "sns.amazonaws.com"},
            "Action": "sqs:SendMessage", "Resource": queue_arn,
            "Condition": {"ArnEquals": {"aws:SourceArn": topic_arn}},
        }],
    })})
    sub_arn = sns.subscribe(TopicArn=topic_arn, Protocol="sqs", Endpoint=queue_arn,
                            ReturnSubscriptionArn=True)["SubscriptionArn"]
    ctx.on_cleanup(_teardown(lambda s=sub_arn: sns.unsubscribe(SubscriptionArn=s), "NotFound"))

    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow", "Principal": {"Service": "rekognition.amazonaws.com"},
                "Action": "sts:AssumeRole",
                "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
            }],
        }),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda r=role_name: _drop_role(iam, r), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role_name, PolicyName="publish-completion", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "sns:Publish", "Resource": topic_arn}],
    }))

    # S3 refuses a LocationConstraint naming us-east-1, its default Region
    where = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}
    }
    s3.create_bucket(Bucket=bucket, **where)
    ctx.on_cleanup(_teardown(lambda b=bucket: _clear_bucket(s3, b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_object(Bucket=bucket, Key=_CLIP, Body=_clip(), ContentType="video/mp4")

    # fixed-wait: a new role's trust and inline policy expose no readiness signal to poll
    time.sleep(10)
    job_id = rek.start_label_detection(
        Video={"S3Object": {"Bucket": bucket, "Name": _CLIP}},
        NotificationChannel={"SNSTopicArn": topic_arn, "RoleArn": role_arn},
        JobTag=job_tag,
    )["JobId"]
    ctx.on_cleanup(lambda j=job_id: _settle_job(ctx, rek, j))
    assert _JOB_ID.fullmatch(job_id), f"StartLabelDetection returned a JobId of shape {job_id[:8]!r}..."

    left = ctx.time_left()
    left = 900.0 if left is None else left
    arrived = _notifications(sqs, queue_url, max(30.0, min(600.0, left - 120)), settle_s=30.0)
    mine = [n for n in arrived if n["payload"].get("JobId") == job_id]
    assert mine, f"no completion notification for the job reached the queue; got {len(arrived)} other(s)"
    # SNS and SQS deliver at least once, so a redelivery repeats the SNS MessageId
    published = {n["sns_id"] for n in mine}
    assert len(published) == 1, (
        f"the job published {len(published)} distinct completion messages, expected 1"
    )

    note = mine[0]
    payload = note["payload"]
    assert note["topic"] == topic_arn, "the queued envelope names another topic than the channel's"
    assert payload.get("Status") == "SUCCEEDED", f"notification Status was {payload.get('Status')!r}"
    assert payload.get("API") == "StartLabelDetection", f"notification API was {payload.get('API')!r}"
    assert payload.get("JobTag") == job_tag, f"notification JobTag was {payload.get('JobTag')!r}"
    assert payload.get("Video") == {"S3ObjectName": _CLIP, "S3Bucket": bucket}, (
        f"notification Video was {payload.get('Video')!r}"
    )
    stamp = payload.get("Timestamp")
    assert isinstance(stamp, int) and 10**12 <= stamp < 10**13, (
        f"notification Timestamp {stamp!r} is not an integer of Unix-millisecond magnitude"
    )

    result = rek.get_label_detection(JobId=job_id, MaxResults=10)
    assert result["JobStatus"] == "SUCCEEDED", (
        f"GetLabelDetection after the SUCCEEDED notification reported {result['JobStatus']!r}"
    )
    assert result.get("JobTag") == job_tag, f"GetLabelDetection JobTag was {result.get('JobTag')!r}"
    assert result["Video"]["S3Object"] == {"Bucket": bucket, "Name": _CLIP}, (
        f"GetLabelDetection Video was {result['Video']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
