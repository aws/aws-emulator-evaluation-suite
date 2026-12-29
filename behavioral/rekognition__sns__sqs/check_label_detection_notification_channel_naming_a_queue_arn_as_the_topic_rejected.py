"""label-detection-notification-channel-naming-a-queue-arn-as-the-topic-rejected."""
from __future__ import annotations

import json
import subprocess
import tempfile
import time
from pathlib import Path

from botocore.exceptions import ClientError

from behavioral_harness import tags
from fidelity_tests_runner import require_tools

CHECK = "label-detection-notification-channel-naming-a-queue-arn-as-the-topic-rejected"
GROUP = "video-notification"
SERVICES = ["rekognition", "sns", "sqs"]

_CLIP_KEY = "clips/plain.mp4"
_TOPIC_PATTERN = r"(^arn:([a-z\d-]+):sns:.*:\w{12}:.+$)"


def _clip(ctx) -> bytes:
    """A three-second H.264 MP4 of two flat colour scenes."""
    with tempfile.TemporaryDirectory() as work:
        out = Path(work) / "plain.mp4"
        made = subprocess.run(
            ["ffmpeg", "-hide_banner", "-loglevel", "error",
             "-f", "lavfi", "-i", "color=c=0x2060a0:s=320x240:d=1.5:r=24",
             "-f", "lavfi", "-i", "color=c=0xe0c040:s=320x240:d=1.5:r=24",
             "-filter_complex", "[0:v][1:v]concat=n=2:v=1[v]", "-map", "[v]",
             "-c:v", "libx264", "-pix_fmt", "yuv420p", "-movflags", "+faststart", str(out)],
            env=ctx.subprocess_env(), capture_output=True, text=True, timeout=120,
        )
        assert made.returncode == 0, f"ffmpeg did not produce the clip: {made.stderr[-400:]!r}"
        return out.read_bytes()


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _drop_bucket(s3, bucket: str) -> None:
    listed = s3.list_objects_v2(Bucket=bucket).get("Contents", [])
    if listed:
        s3.delete_objects(Bucket=bucket, Delete={"Objects": [{"Key": o["Key"]} for o in listed]})
    s3.delete_bucket(Bucket=bucket)


def _drop_role(iam, role: str) -> None:
    for name in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=name)
    iam.delete_role(RoleName=role)


def _left(ctx, cap: float, margin: float = 90.0) -> float:
    left = ctx.time_left()
    left = 900.0 if left is None else left
    return max(30.0, min(cap, left - margin))


def _wind_down(ctx, rek, job_id: str) -> None:
    """Wait for the job to leave IN_PROGRESS, so nothing it reads is deleted under it."""
    deadline = time.monotonic() + _left(ctx, 600.0, margin=30.0)
    while True:
        if rek.get_label_detection(JobId=job_id, MaxResults=1)["JobStatus"] != "IN_PROGRESS":
            return
        if time.monotonic() > deadline:
            raise AssertionError("the label detection job was still IN_PROGRESS at cleanup")
        time.sleep(2)


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _statuses_until(ctx, sqs, queue_url: str, job_id: str) -> list[dict]:
    """Every status the queue receives up to and including the one for ``job_id``."""
    seen = []
    deadline = time.monotonic() + _left(ctx, 900.0)
    while time.monotonic() < deadline:
        got = sqs.receive_message(QueueUrl=queue_url, MaxNumberOfMessages=10, WaitTimeSeconds=20)
        for msg in got.get("Messages", []):
            sqs.delete_message(QueueUrl=queue_url, ReceiptHandle=msg["ReceiptHandle"])
            seen.append(json.loads(msg["Body"]))
        if any(s.get("JobId") == job_id for s in seen):
            return seen
    raise AssertionError("no completion status for the control job reached the queue")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:eventing", "plane:data",
      "concern:data-plane", "dp:api")
def run(ctx) -> None:
    """StartLabelDetection whose NotificationChannel names a queue ARN where the topic ARN goes
    is refused with ValidationException, while the same request naming the topic starts a
    job whose completion status alone reaches the subscribed queue.

    Reference: https://docs.aws.amazon.com/rekognition/latest/dg/api-video.html
    """
    require_tools("ffmpeg")
    iam = ctx.client("iam")
    s3 = ctx.client("s3")
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")
    rek = ctx.client("rekognition")
    tag = [{"Key": "sim2real", "Value": CHECK}]

    role = ctx.unique_name("sim2real-xsvc-rekpub-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "rekognition.amazonaws.com"},
            "Action": "sts:AssumeRole",
            "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
        }],
    }
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=tag)["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda r=role: _drop_role(iam, r), "NoSuchEntity"))

    topic_arn = sns.create_topic(Name=ctx.unique_name("sim2real-xsvc-rekdone-"), Tags=tag)["TopicArn"]
    ctx.on_cleanup(_teardown(lambda t=topic_arn: sns.delete_topic(TopicArn=t), "NotFound"))
    iam.put_role_policy(RoleName=role, PolicyName="publish-job-status", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "sns:Publish", "Resource": topic_arn}],
    }))

    queue_url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-xsvc-rekstatus-"),
                                 tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda q=queue_url: sqs.delete_queue(QueueUrl=q),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(QueueUrl=queue_url,
                                         AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    sqs.set_queue_attributes(QueueUrl=queue_url, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "sns.amazonaws.com"},
            "Action": "sqs:SendMessage",
            "Resource": queue_arn,
            "Condition": {"ArnEquals": {"aws:SourceArn": topic_arn}},
        }],
    })})
    sub_arn = sns.subscribe(TopicArn=topic_arn, Protocol="sqs", Endpoint=queue_arn,
                            Attributes={"RawMessageDelivery": "true"},
                            ReturnSubscriptionArn=True)["SubscriptionArn"]
    ctx.on_cleanup(_teardown(lambda s=sub_arn: sns.unsubscribe(SubscriptionArn=s), "NotFound"))

    bucket = ctx.unique_name("sim2real-xsvc-rekclip-").lower()
    params = {"Bucket": bucket}
    if ctx.region != "us-east-1":  # S3 refuses a LocationConstraint naming us-east-1
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(_teardown(lambda b=bucket: _drop_bucket(s3, b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": tag})
    s3.put_object(Bucket=bucket, Key=_CLIP_KEY, Body=_clip(ctx), ContentType="video/mp4")

    # fixed-wait: a new role's trust and inline policy expose no readiness condition to poll.
    time.sleep(10)
    video = {"S3Object": {"Bucket": bucket, "Name": _CLIP_KEY}}
    job_tag = "queue-as-topic"

    got = _refusal(lambda: rek.start_label_detection(
        Video=video, JobTag=job_tag,
        NotificationChannel={"SNSTopicArn": queue_arn, "RoleArn": role_arn},
    ))
    expected = ("ValidationException", (
        f"1 validation error detected: Value '{queue_arn}' at 'notificationChannel.sNSTopicArn' "
        "failed to satisfy constraint: Member must satisfy regular expression pattern: "
        + _TOPIC_PATTERN
    ))
    assert got == expected, f"a queue ARN as SNSTopicArn was answered {got!r}, expected {expected!r}"

    job_id = rek.start_label_detection(
        Video=video, JobTag=job_tag,
        NotificationChannel={"SNSTopicArn": topic_arn, "RoleArn": role_arn},
    )["JobId"]
    ctx.on_cleanup(lambda j=job_id: _wind_down(ctx, rek, j))

    seen = _statuses_until(ctx, sqs, queue_url, job_id)
    jobs = {s.get("JobId") for s in seen}
    assert jobs == {job_id}, (
        f"the queue received statuses for {len(jobs)} job(s); expected only the control job's"
    )
    control = [s for s in seen if s.get("JobId") == job_id][0]
    assert control.get("Status") == "SUCCEEDED" and control.get("JobTag") == job_tag, (
        f"the control job's status was {control.get('Status')!r} with JobTag "
        f"{control.get('JobTag')!r}, expected SUCCEEDED and {job_tag!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
