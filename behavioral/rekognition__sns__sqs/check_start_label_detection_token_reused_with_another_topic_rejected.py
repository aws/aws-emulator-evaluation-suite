"""start-label-detection-token-reused-with-another-topic-rejected."""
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

CHECK = "start-label-detection-token-reused-with-another-topic-rejected"
GROUP = "video-notification"
SERVICES = ["rekognition", "sns", "sqs"]

_KEY = "reels/amber.mp4"


def _tolerate(undo, *codes: str):
    """A cleanup running ``undo``; any error but the named not-found codes propagates."""
    def step() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise
    return step


def _refusal(fn) -> tuple:
    """(code, message) of the refusal ``fn`` raises; an accepted call fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the start was expected to be refused, but it returned {answer!r}")


def _amber_clip(ctx) -> bytes:
    """A short flat amber H.264 MP4 rendered locally."""
    with tempfile.TemporaryDirectory() as tmp:
        out = Path(tmp) / "amber.mp4"
        made = subprocess.run(
            ["ffmpeg", "-hide_banner", "-loglevel", "error", "-y", "-f", "lavfi",
             "-i", "color=c=orange:s=640x360:d=2:r=25", "-c:v", "libx264", "-pix_fmt", "yuv420p",
             "-movflags", "+faststart", str(out)],
            env=ctx.subprocess_env(), capture_output=True, text=True, timeout=120,
        )
        assert made.returncode == 0, f"ffmpeg could not render the clip: {made.stderr[-400:]!r}"
        return out.read_bytes()


def _clear_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        held = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if held:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": held, "Quiet": True})
    s3.delete_bucket(Bucket=bucket)


def _remove_role(iam, role: str) -> None:
    for policy in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=policy)
    iam.delete_role(RoleName=role)


def _stop_at(ctx, cap: float) -> float:
    left = ctx.time_left()
    return time.monotonic() + (cap if left is None else max(5.0, min(cap, left - 45.0)))


def _finish(ctx, rek, job_id: str) -> None:
    """Block until the job is past IN_PROGRESS, so nothing it publishes through is gone first."""
    stop = _stop_at(ctx, 300.0)
    nap = 1.0
    while rek.get_label_detection(JobId=job_id, MaxResults=1)["JobStatus"] == "IN_PROGRESS":
        if time.monotonic() > stop:
            raise AssertionError("a label-detection job was still IN_PROGRESS at cleanup")
        time.sleep(nap)
        nap = min(nap * 1.5, 2.0)


def _job_ids_until(ctx, sqs, queue_url: str, wanted: str) -> set:
    """Every JobId the queue's SNS notices name, read until one names ``wanted``."""
    stop = _stop_at(ctx, 600.0)
    named: set = set()
    while time.monotonic() < stop:
        named |= _receive_job_ids(sqs, queue_url, 10)
        if wanted in named:
            return named
    raise AssertionError(f"no notice for the expected job arrived; the queue named {len(named)} job(s)")


def _receive_job_ids(sqs, queue_url: str, wait_s: int) -> set:
    """The JobIds named by one long-poll batch of SNS notices, each message deleted once read."""
    named: set = set()
    for msg in sqs.receive_message(QueueUrl=queue_url, MaxNumberOfMessages=10,
                                   WaitTimeSeconds=wait_s).get("Messages", []):
        sqs.delete_message(QueueUrl=queue_url, ReceiptHandle=msg["ReceiptHandle"])
        named.add(json.loads(json.loads(msg["Body"])["Message"]).get("JobId"))
    return named


def _late_job_ids(ctx, sqs, queue_urls: list, quiet_s: float) -> dict:
    """Per queue, the JobIds still arriving, read until no queue has delivered for ``quiet_s``."""
    stop = _stop_at(ctx, 240.0)
    named: dict = {url: set() for url in queue_urls}
    quiet_since = time.monotonic()
    while time.monotonic() - quiet_since < quiet_s:
        if time.monotonic() > stop:
            raise AssertionError("the queues kept receiving job notices past the drain budget")
        for url in queue_urls:
            batch = _receive_job_ids(sqs, url, 5)
            if batch:
                named[url] |= batch
                quiet_since = time.monotonic()
    return named


def _check_job_id(job) -> None:
    """A StartLabelDetection JobId matches the model's pattern and length."""
    assert isinstance(job, str) and re.fullmatch(r"[A-Za-z0-9_-]{1,64}", job), (
        f"StartLabelDetection returned a JobId of shape {type(job).__name__} "
        f"length {len(job) if isinstance(job, str) else 0}, not 1-64 of [A-Za-z0-9_-]"
    )


def _topic_with_queue(ctx, sns, sqs, label: str) -> tuple:
    """A tagged topic and a queue subscribed to it, each with its teardown registered."""
    topic = sns.create_topic(Name=ctx.unique_name(f"sim2real-xsvc-rek{label}-"),
                             Tags=[{"Key": "sim2real", "Value": CHECK}])["TopicArn"]
    ctx.on_cleanup(_tolerate(lambda t=topic: sns.delete_topic(TopicArn=t), "NotFound"))
    qname = ctx.unique_name(f"sim2real-xsvc-rek{label}q-")
    qarn = f"arn:{topic.split(':')[1]}:sqs:{ctx.region}:{ctx.account}:{qname}"
    policy = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "sns.amazonaws.com"},
        "Action": "sqs:SendMessage", "Resource": qarn,
        "Condition": {"ArnEquals": {"aws:SourceArn": topic}}}]}
    url = sqs.create_queue(QueueName=qname, tags={"sim2real": CHECK},
                           Attributes={"Policy": json.dumps(policy)})["QueueUrl"]
    ctx.on_cleanup(_tolerate(lambda u=url: sqs.delete_queue(QueueUrl=u),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    sub = sns.subscribe(TopicArn=topic, Protocol="sqs", Endpoint=qarn,
                        ReturnSubscriptionArn=True)["SubscriptionArn"]
    ctx.on_cleanup(_tolerate(lambda s=sub: sns.unsubscribe(SubscriptionArn=s), "NotFound"))
    return topic, url


@tags("axis:rejection", "cap:c1", "concern:eventing", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """Reusing a StartLabelDetection ClientRequestToken with another SNS topic is refused with
    IdempotentParameterMismatchException: that topic's queue hears only a job started for it.

    Reference: https://docs.aws.amazon.com/rekognition/latest/dg/api-video.html
    """
    require_tools("ffmpeg")
    s3, sns, sqs = ctx.client("s3"), ctx.client("sns"), ctx.client("sqs")
    iam, rek = ctx.client("iam"), ctx.client("rekognition")
    clip = _amber_clip(ctx)

    bucket = ctx.unique_name("sim2real-xsvc-rektok-").lower()
    loc = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **loc)
    ctx.on_cleanup(_tolerate(lambda b=bucket: _clear_bucket(s3, b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_object(Bucket=bucket, Key=_KEY, Body=clip, ContentType="video/mp4")

    first_topic, first_queue = _topic_with_queue(ctx, sns, sqs, "one")
    other_topic, other_queue = _topic_with_queue(ctx, sns, sqs, "two")

    role = ctx.unique_name("sim2real-xsvc-rektokpub-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "rekognition.amazonaws.com"},
        "Action": "sts:AssumeRole",
        "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}}}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_tolerate(lambda r=role: _remove_role(iam, r), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="publish-both", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": "sns:Publish", "Resource": [first_topic, other_topic]}]}))
    # fixed-wait: a new role and its inline policy expose no readiness signal to poll, and the
    # job's publish happens later inside the service, where no caller-side retry can reach it.
    time.sleep(15)

    video = {"S3Object": {"Bucket": bucket, "Name": _KEY}}
    token = ctx.unique_name("tok-")
    first_job = rek.start_label_detection(
        Video=video, ClientRequestToken=token, JobTag="amber",
        NotificationChannel={"SNSTopicArn": first_topic, "RoleArn": role_arn})["JobId"]
    ctx.on_cleanup(lambda j=first_job: _finish(ctx, rek, j))
    _check_job_id(first_job)

    again = rek.start_label_detection(
        Video=video, ClientRequestToken=token, JobTag="amber",
        NotificationChannel={"SNSTopicArn": first_topic, "RoleArn": role_arn})["JobId"]
    assert again == first_job, "an identical start with the same token returned a different JobId"

    got = _refusal(lambda: rek.start_label_detection(
        Video=video, ClientRequestToken=token, JobTag="amber",
        NotificationChannel={"SNSTopicArn": other_topic, "RoleArn": role_arn}))
    in_use = f"The ClientRequestToken: '{token}' you have supplied is already in use."
    assert got == ("IdempotentParameterMismatchException", in_use), (
        f"reusing the token with another topic answered {got!r}"
    )

    second_job = rek.start_label_detection(
        Video=video, ClientRequestToken=ctx.unique_name("tok-"), JobTag="amber",
        NotificationChannel={"SNSTopicArn": other_topic, "RoleArn": role_arn})["JobId"]
    ctx.on_cleanup(lambda j=second_job: _finish(ctx, rek, j))
    _check_job_id(second_job)
    assert second_job != first_job, "a start with a fresh token reused the first JobId"

    heard_first = _job_ids_until(ctx, sqs, first_queue, first_job)
    heard_other = _job_ids_until(ctx, sqs, other_queue, second_job)
    # Keep reading after both notices, so a notice from a job the refused start made is seen.
    late = _late_job_ids(ctx, sqs, [first_queue, other_queue], 30.0)
    heard_first |= late[first_queue]
    heard_other |= late[other_queue]
    assert heard_first == {first_job}, (
        f"the first topic's queue named {len(heard_first)} distinct jobs, expected only the first"
    )
    assert heard_other == {second_job}, (
        f"the other topic's queue named {len(heard_other)} distinct jobs; the refused start "
        f"must add none beside the job started for that topic"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
