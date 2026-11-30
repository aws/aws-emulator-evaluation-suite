"""s3-bucket-notification-to-sqs-needs-queue-permission-then-delivers-athenas-result-object."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "s3-bucket-notification-to-sqs-needs-queue-permission-then-delivers-athenas-result-object"
GROUP = "event-propagation"
SERVICES = ["athena", "s3", "sqs"]

_PREFIX = "results/"


def _error(fn):
    """The botocore ``(Error.Code, Error.Message)`` raised by fn(); raises on unexpected success."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises unless its code is not-found."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _make_bucket(ctx):
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-xsvc-athena-ntf-")
    kwargs = {"Bucket": bucket}
    if ctx.region and ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)

    def _empty_and_delete():
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            objs = page.get("Contents", [])
            if objs:
                s3.delete_objects(
                    Bucket=bucket, Delete={"Objects": [{"Key": o["Key"]} for o in objs]}
                )
        s3.delete_bucket(Bucket=bucket)

    ctx.on_cleanup(_teardown(_empty_and_delete, "NoSuchBucket"))
    s3.put_bucket_tagging(
        Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]}
    )
    return bucket


def _make_queue(ctx):
    sqs = ctx.client("sqs")
    name = ctx.unique_name("sim2real-xsvc-athena-ntf-")
    url = sqs.create_queue(
        QueueName=name, tags={"sim2real": CHECK}
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(
        lambda: sqs.delete_queue(QueueUrl=url),
        "AWS.SimpleQueueService.NonExistentQueue", "QueueDoesNotExist"))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"][
        "QueueArn"
    ]
    return url, arn


def _notification_config(queue_arn, prefix):
    return {
        "QueueConfigurations": [
            {
                "QueueArn": queue_arn,
                "Events": ["s3:ObjectCreated:*"],
                "Filter": {"Key": {"FilterRules": [{"Name": "prefix", "Value": prefix}]}},
            }
        ]
    }


def _grant_s3_to_queue(ctx, sqs, queue_url, queue_arn, bucket):
    account_id = ctx.account
    sqs.set_queue_attributes(
        QueueUrl=queue_url,
        Attributes={
            "Policy": json.dumps(
                {
                    "Version": "2012-10-17",
                    "Statement": [
                        {
                            "Sid": "AllowS3EventNotification",
                            "Effect": "Allow",
                            "Principal": {"Service": "s3.amazonaws.com"},
                            "Action": "sqs:SendMessage",
                            "Resource": queue_arn,
                            "Condition": {
                                "ArnEquals": {"aws:SourceArn": f"arn:aws:s3:::{bucket}"},
                                "StringEquals": {"aws:SourceAccount": account_id},
                            },
                        }
                    ],
                }
            )
        },
    )


def _wait_terminal(athena, qid, timeout_s=300, interval_s=2):
    """Poll GetQueryExecution to a terminal state with a bounded deadline; raises on timeout."""
    terminal = ("SUCCEEDED", "FAILED", "CANCELLED")
    deadline = time.monotonic() + timeout_s
    state = None
    while time.monotonic() < deadline:
        state = athena.get_query_execution(QueryExecutionId=qid)["QueryExecution"]["Status"][
            "State"
        ]
        if state in terminal:
            return state
        time.sleep(interval_s)
    raise AssertionError(
        f"query {qid} did not reach a terminal state within {timeout_s}s (last={state})"
    )


def _collect_notification(ctx, queue_url, *, bucket, key, timeout_s=180):
    """Drain the queue until an s3:ObjectCreated record for ``bucket``/``key`` arrives.

    Raises on timeout; non-matching messages are deleted as they are read.
    """
    sqs = ctx.client("sqs")
    deadline = time.monotonic() + timeout_s
    seen = []
    while time.monotonic() < deadline:
        resp = sqs.receive_message(QueueUrl=queue_url, MaxNumberOfMessages=10, WaitTimeSeconds=10)
        for msg in resp.get("Messages", []):
            sqs.delete_message(QueueUrl=queue_url, ReceiptHandle=msg["ReceiptHandle"])
            body = json.loads(msg["Body"])
            for record in body.get("Records", []):
                s3_detail = record["s3"]
                seen.append((s3_detail["bucket"]["name"], s3_detail["object"]["key"]))
                if s3_detail["bucket"]["name"] == bucket and s3_detail["object"]["key"] == key:
                    return record
    raise AssertionError(
        f"no s3:ObjectCreated record for {bucket}/{key} arrived within {timeout_s}s; "
        f"records seen were {seen!r}"
    )


@tags("axis:rejection", "cap:c1", "concern:eventing", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A bucket notification to an SQS queue with no send permission is refused at configuration
    time, and granting that permission lets it later deliver the object Athena's query wrote.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/how-to-enable-disable-notification-intro.html
    """
    s3 = ctx.client("s3")
    sqs = ctx.client("sqs")
    athena = ctx.client("athena")

    bucket = _make_bucket(ctx)
    queue_url, queue_arn = _make_queue(ctx)

    code, message = _error(
        lambda: s3.put_bucket_notification_configuration(
            Bucket=bucket, NotificationConfiguration=_notification_config(queue_arn, _PREFIX)
        )
    )
    assert code == "InvalidArgument", (
        f"configuring a queue destination with no send permission must be refused with "
        f"InvalidArgument, got {code!r}: {message!r}"
    )
    assert message == (
        "Unable to validate the following destination configurations"
    ), f"the refusal message must name the validation failure, got {message!r}"

    current = s3.get_bucket_notification_configuration(Bucket=bucket)
    assert "QueueConfigurations" not in current, (
        f"a refused PutBucketNotificationConfiguration must leave the bucket with no queue "
        f"configuration; got {current.get('QueueConfigurations')!r}"
    )

    _grant_s3_to_queue(ctx, sqs, queue_url, queue_arn, bucket)
    s3.put_bucket_notification_configuration(
        Bucket=bucket, NotificationConfiguration=_notification_config(queue_arn, _PREFIX)
    )
    restored = s3.get_bucket_notification_configuration(Bucket=bucket)
    restored_arns = [q["QueueArn"] for q in restored.get("QueueConfigurations", [])]
    assert restored_arns == [queue_arn], (
        f"after granting send permission, the identical configuration call must be accepted and "
        f"read back; got {restored_arns!r}"
    )

    marker = ctx.unique_name("").replace("-", "")[:12]
    out = f"s3://{bucket}/{_PREFIX}"
    qid = athena.start_query_execution(
        QueryString=f"SELECT 'sim2real-ntf-{marker}' AS marker",
        ResultConfiguration={"OutputLocation": out},
    )["QueryExecutionId"]
    state = _wait_terminal(athena, qid)
    assert state == "SUCCEEDED", f"the query that produces the notified object must SUCCEED, got {state}"

    result_key = f"{_PREFIX}{qid}.csv"
    body = s3.get_object(Bucket=bucket, Key=result_key)["Body"].read()
    want_body = f'"marker"\n"sim2real-ntf-{marker}"\n'.encode()
    assert body == want_body, (
        f"the result object at {result_key!r} must hold the quoted header and marker row "
        f"{want_body!r}, got {body!r}"
    )

    record = _collect_notification(ctx, queue_url, bucket=bucket, key=result_key)
    assert record["eventName"] == "ObjectCreated:Put", (
        f"the delivered record must describe the result object's single PUT, got "
        f"{record['eventName']!r}"
    )
    assert record["s3"]["bucket"]["name"] == bucket, (
        f"the delivered record must name this check's bucket, got "
        f"{record['s3']['bucket']['name']!r}"
    )
    assert record["s3"]["object"]["key"] == result_key, (
        f"the delivered record must name the exact result object Athena wrote, got "
        f"{record['s3']['object']['key']!r}"
    )
    assert int(record["s3"]["object"]["size"]) == len(want_body), (
        f"the delivered record's size must equal the result body's {len(want_body)} bytes, got "
        f"{record['s3']['object']['size']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
