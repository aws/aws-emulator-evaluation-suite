"""s3-sqs-source-ingests-only-objects-the-notification-announces."""
from __future__ import annotations

import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "s3-sqs-source-ingests-only-objects-the-notification-announces"
GROUP = "s3-sqs-source"
SERVICES = ["osis", "s3", "sqs"]

_ANNOUNCED = "incoming/"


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


def _left(ctx, cap: float) -> float:
    left = ctx.time_left()
    left = 900.0 if left is None else left
    return max(5.0, min(cap, left - 120.0))


def _new_bucket(ctx, s3, prefix: str) -> str:
    name = ctx.unique_name(prefix).lower()
    location = {} if ctx.region == "us-east-1" else {"CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=name, **location)
    ctx.on_cleanup(_teardown(lambda b=name: _empty_and_delete(s3, b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return name


def _empty_and_delete(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if keys:
            errors = s3.delete_objects(Bucket=bucket, Delete={"Objects": keys}).get("Errors")
            if errors:
                raise AssertionError(f"DeleteObjects left {len(errors)} object(s): {errors[:2]!r}")
    s3.delete_bucket(Bucket=bucket)


def _drop_role(iam, role: str) -> None:
    for policy in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=policy)
    iam.delete_role(RoleName=role)


def _state(osis, name: str) -> str:
    return osis.get_pipeline(PipelineName=name)["Pipeline"]["Status"]


def _remove_pipeline(osis, name: str) -> None:
    """Delete once settled and wait until gone, so its queue, buckets and role outlive it."""
    deadline = time.monotonic() + 600
    settled = {"ACTIVE", "STOPPED", "CREATE_FAILED", "UPDATE_FAILED", "START_FAILED", "STOP_FAILED"}
    deleting = False
    while True:
        try:
            state = _state(osis, name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if not deleting and state in settled:
            osis.delete_pipeline(PipelineName=name)
            deleting = True
        elif state == "DELETING":
            deleting = True
        if time.monotonic() > deadline:
            raise AssertionError(f"pipeline {name} is still {state!r}; its delete did not finish")
        time.sleep(2)


def _start_pipeline(ctx, osis, name: str, body: str) -> None:
    """CreatePipeline and wait for ACTIVE; a role not yet propagated is refused as unassumable."""
    delay = 2.0
    for attempt in range(10):
        try:
            osis.create_pipeline(
                PipelineName=name, MinUnits=1, MaxUnits=1, PipelineConfigurationBody=body,
                Tags=[{"Key": "sim2real", "Value": CHECK}],
            )
            break
        except ClientError as exc:
            err = exc.response["Error"]
            if attempt == 9 or err["Code"] != "ValidationException" or "assume" not in err.get("Message", ""):
                raise
        time.sleep(delay)
        delay = min(delay * 2, 20.0)
    deadline = time.monotonic() + _left(ctx, 1200.0)
    while True:
        state = _state(osis, name)
        if state == "ACTIVE":
            return
        assert state != "CREATE_FAILED", f"pipeline {name} went to CREATE_FAILED, expected ACTIVE"
        assert time.monotonic() < deadline, f"pipeline {name} is {state!r} at the deadline, not ACTIVE"
        time.sleep(2)


def _sink_events(s3, bucket: str) -> list[dict]:
    events: list[dict] = []
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            data = s3.get_object(Bucket=bucket, Key=obj["Key"])["Body"].read().decode("utf-8")
            events.extend(json.loads(line) for line in data.splitlines() if line.strip())
    return events


def _await_lines(ctx, s3, bucket: str, lines: set[str]) -> list[dict]:
    deadline = time.monotonic() + _left(ctx, 420.0)
    while True:
        events = _sink_events(s3, bucket)
        if lines <= {e.get("message") for e in events}:
            return events
        assert time.monotonic() < deadline, (
            f"lines {sorted(lines)!r} never reached the sink; it holds {events!r}"
        )
        time.sleep(2)


def _await_drained(ctx, sqs, queue_url: str) -> None:
    """The pipeline deletes each notification it has processed, so the queue empties."""
    names = ["ApproximateNumberOfMessages", "ApproximateNumberOfMessagesNotVisible"]
    deadline = time.monotonic() + _left(ctx, 300.0)
    while True:
        attrs = sqs.get_queue_attributes(QueueUrl=queue_url, AttributeNames=names)["Attributes"]
        if all(attrs[n] == "0" for n in names):
            return
        assert time.monotonic() < deadline, f"the notification queue never drained: {attrs!r}"
        time.sleep(2)


def _config(queue_url: str, source: str, sink: str, role_arn: str, region: str) -> str:
    return f"""version: "2"
object-relay:
  source:
    s3:
      notification_type: "sqs"
      compression: "none"
      codec:
        newline:
      sqs:
        queue_url: "{queue_url}"
      aws:
        region: "{region}"
        sts_role_arn: "{role_arn}"
  sink:
    - s3:
        aws:
          region: "{region}"
          sts_role_arn: "{role_arn}"
        bucket: "{sink}"
        object_key:
          path_prefix: "relayed/"
        codec:
          ndjson:
        threshold:
          event_count: 1
          event_collect_timeout: "60s"
"""


@tags("axis:negative-delivery", "cap:c3", "concern:data-plane", "concern:eventing", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A pipeline's S3 source reads each object an S3 event notification puts on its SQS queue, one event
    per line into the sink; an object the notification filter excludes is never read until it is
    written under the announced prefix.
    """
    iam = ctx.client("iam")
    osis = ctx.client("osis")
    s3 = ctx.client("s3")
    sqs = ctx.client("sqs")
    region = ctx.region

    queue_name = ctx.unique_name("sim2real-xsvc-notify-")
    queue_url = sqs.create_queue(QueueName=queue_name, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=queue_url: sqs.delete_queue(QueueUrl=u), "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(QueueUrl=queue_url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    assert re.fullmatch(rf"arn:[^:]+:sqs:{re.escape(region)}:{ctx.account}:{re.escape(queue_name)}", queue_arn), (
        f"QueueArn has an unexpected form: {queue_arn!r}"
    )
    partition = queue_arn.split(":")[1]

    source = _new_bucket(ctx, s3, "sim2real-xsvc-src-")
    sink = _new_bucket(ctx, s3, "sim2real-xsvc-dst-")

    sqs.set_queue_attributes(QueueUrl=queue_url, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "s3.amazonaws.com"},
            "Action": "sqs:SendMessage",
            "Resource": queue_arn,
            "Condition": {
                "ArnEquals": {"aws:SourceArn": f"arn:{partition}:s3:::{source}"},
                "StringEquals": {"aws:SourceAccount": ctx.account},
            },
        }],
    })})
    s3.put_bucket_notification_configuration(Bucket=source, NotificationConfiguration={
        "QueueConfigurations": [{
            "QueueArn": queue_arn,
            "Events": ["s3:ObjectCreated:*"],
            "Filter": {"Key": {"FilterRules": [{"Name": "prefix", "Value": _ANNOUNCED}]}},
        }],
    })

    role = ctx.unique_name("sim2real-xsvc-relay-")
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Principal": {"Service": "osis-pipelines.amazonaws.com"},
                "Action": "sts:AssumeRole",
                "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
            }],
        }),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda r=role: _drop_role(iam, r), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="relay", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": ["s3:GetObject"], "Resource": f"arn:{partition}:s3:::{source}/*"},
            {"Effect": "Allow", "Action": ["s3:ListBucket", "s3:GetBucketLocation"],
             "Resource": f"arn:{partition}:s3:::{source}"},
            {"Effect": "Allow", "Action": ["sqs:ReceiveMessage", "sqs:DeleteMessage", "sqs:ChangeMessageVisibility"],
             "Resource": queue_arn},
            {"Effect": "Allow", "Action": ["s3:PutObject", "s3:AbortMultipartUpload"],
             "Resource": f"arn:{partition}:s3:::{sink}/*"},
        ],
    }))

    name = ctx.unique_name("sim2real-xsvc-")
    ctx.on_cleanup(_teardown(lambda n=name: _remove_pipeline(osis, n), "ResourceNotFoundException"))
    _start_pipeline(ctx, osis, name, _config(queue_url, source, sink, role_arn, region))

    tag = uuid.uuid4().hex
    hidden_line = f"unannounced-{tag}"
    hidden_key = f"elsewhere/{tag}.log"
    s3.put_object(Bucket=source, Key=hidden_key, Body=(hidden_line + "\n").encode())

    shown_key = f"{_ANNOUNCED}{tag}.log"
    shown_lines = [f"first-{tag}", f"second-{tag}"]
    s3.put_object(Bucket=source, Key=shown_key, Body=("\n".join(shown_lines) + "\n").encode())

    events = _await_lines(ctx, s3, sink, set(shown_lines))
    relayed = {e["message"]: e for e in events if e.get("message") in shown_lines}
    for line in shown_lines:
        assert relayed[line] == {"message": line, "s3": {"bucket": source, "key": shown_key}}, (
            f"the event for line {line!r} is {relayed[line]!r}"
        )

    # The excluded key raises no notification; an announced object written after it, once in the
    # sink with the queue empty, bounds the absence by a delivery on the same wiring.
    later_line = f"later-{tag}"
    later_key = f"{_ANNOUNCED}later-{tag}.log"
    s3.put_object(Bucket=source, Key=later_key, Body=(later_line + "\n").encode())
    events = _await_lines(ctx, s3, sink, {later_line})
    later = [e for e in events if e.get("message") == later_line]
    assert all(e == {"message": later_line, "s3": {"bucket": source, "key": later_key}} for e in later), (
        f"the later announced line came through as {later!r}"
    )
    _await_drained(ctx, sqs, queue_url)
    messages = {e.get("message") for e in _sink_events(s3, sink)}
    assert hidden_line not in messages, f"a line from the unannounced object reached the sink: {sorted(messages)!r}"

    moved_key = f"{_ANNOUNCED}moved-{tag}.log"
    s3.copy_object(Bucket=source, Key=moved_key, CopySource={"Bucket": source, "Key": hidden_key})
    events = _await_lines(ctx, s3, sink, {hidden_line})
    moved = [e for e in events if e.get("message") == hidden_line]
    assert all(e == {"message": hidden_line, "s3": {"bucket": source, "key": moved_key}} for e in moved), (
        f"the line written under the announced prefix came through as {moved!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
