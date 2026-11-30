"""textract-notification-channel-naming-a-queue-instead-of-a-topic-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "textract-notification-channel-naming-a-queue-instead-of-a-topic-rejected"
GROUP = "cross-service"
SERVICES = ["iam", "s3", "sns", "sqs", "textract"]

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


def _refusal(call) -> tuple[str, str]:
    """(code, message) of the error ``call`` raises; a success means the input was accepted, which fails."""
    try:
        resp = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {resp!r}")


def _pdf(text: str) -> bytes:
    """One Letter-size page with ``text`` set in Helvetica; offsets computed so the xref is valid."""
    content = f"BT /F1 30 Tf 90 650 Td ({text}) Tj ET".encode()
    bodies = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
        b"/Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>",
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
        b"<< /Length %d >>\nstream\n" % len(content) + content + b"\nendstream",
    ]
    doc = bytearray(b"%PDF-1.4\n")
    starts = []
    for idx, body in enumerate(bodies, start=1):
        starts.append(len(doc))
        doc += b"%d 0 obj\n" % idx + body + b"\nendobj\n"
    table_at = len(doc)
    doc += b"xref\n0 %d\n0000000000 65535 f \n" % (len(bodies) + 1)
    doc += b"".join(b"%010d 00000 n \n" % s for s in starts)
    doc += b"trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n" % (len(bodies) + 1, table_at)
    return bytes(doc)


def _drop_role(iam, role: str) -> None:
    for pol in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=pol)
    iam.delete_role(RoleName=role)


def _drop_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _notes(sqs, url: str) -> list[dict]:
    resp = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=5)
    found = []
    for msg in resp.get("Messages", []):
        found.append(json.loads(json.loads(msg["Body"])["Message"]))
        sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
    return found


@tags("axis:rejection", "cap:c1", "concern:eventing", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """StartDocumentTextDetection refuses a NotificationChannel naming the subscriber queue's ARN as
    its SNSTopicArn with InvalidParameterException; naming the topic, the job's completion status
    (its API, document and tag) reaches the queue, and only that job's.

    Reference: https://docs.aws.amazon.com/textract/latest/dg/api-async.html
    """
    iam = ctx.client("iam")
    s3 = ctx.client("s3")
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")
    textract = ctx.client("textract")
    stem = ctx.unique_name("sim2real-xsvc-txtq")

    role = stem[:64]
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "textract.amazonaws.com"},
            "Action": "sts:AssumeRole"}]}),
        Tags=[{"Key": "sim2real", "Value": "textract-queue-arn"}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _drop_role(iam, role), "NoSuchEntity"))

    bucket = stem.lower()[:63]
    params = {"Bucket": bucket}
    if ctx.region != "us-east-1":  # us-east-1 is the one Region that takes no LocationConstraint
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(_teardown(lambda: _drop_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket,
                          Tagging={"TagSet": [{"Key": "sim2real", "Value": "textract-queue-arn"}]})
    s3.put_object(Bucket=bucket, Key="in/receipt.pdf", Body=_pdf("RECEIPT 3307"),
                  ContentType="application/pdf")
    document = {"S3Object": {"Bucket": bucket, "Name": "in/receipt.pdf"}}

    url = sqs.create_queue(QueueName=stem, tags={"sim2real": "textract-queue-arn"})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]

    topic = sns.create_topic(Name=stem, Tags=[{"Key": "sim2real", "Value": "textract-queue-arn"}])["TopicArn"]
    ctx.on_cleanup(_teardown(lambda: sns.delete_topic(TopicArn=topic), "NotFound"))
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "sns.amazonaws.com"},
                       "Action": "sqs:SendMessage", "Resource": queue_arn,
                       "Condition": {"ArnEquals": {"aws:SourceArn": topic}}}],
    })})
    sub = sns.subscribe(TopicArn=topic, Protocol="sqs", Endpoint=queue_arn,
                        ReturnSubscriptionArn=True)["SubscriptionArn"]
    ctx.on_cleanup(_teardown(lambda: sns.unsubscribe(SubscriptionArn=sub), "NotFound"))
    iam.put_role_policy(RoleName=role, PolicyName="publish", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "sns:Publish", "Resource": topic}],
    }))

    code, message = _refusal(lambda: textract.start_document_text_detection(
        DocumentLocation=document,
        NotificationChannel={"SNSTopicArn": queue_arn, "RoleArn": role_arn},
        JobTag="queue-arn",
    ))
    assert (code, message) == ("InvalidParameterException", "Request has invalid parameters"), (
        f"queue ARN as SNSTopicArn: got {(code, message)!r}")

    # Control: the identical request naming the topic starts a job whose status reaches the queue.
    # The role may still be propagating, so a job that never notifies is replaced, at most 4 times.
    job_ids: list[str] = []
    received: list[dict] = []
    for _ in range(4):
        started = time.monotonic()
        job_id = textract.start_document_text_detection(
            DocumentLocation=document,
            NotificationChannel={"SNSTopicArn": topic, "RoleArn": role_arn},
            JobTag="topic-arn",
        )["JobId"]
        assert re.fullmatch(r"[0-9a-f]{64}", job_id), (
            f"JobId is {len(job_id)} characters, expected 64 lowercase hex digits")
        job_ids.append(job_id)
        deadline = time.monotonic() + 120
        while time.monotonic() < deadline and not received:
            received = _notes(sqs, url)
        if received:
            break
    assert received, "no completion status reached the queue for a job naming the topic"
    # The refused request started no job: for as long again as the control's status took to
    # arrive, the queue holds no status tagged with the refused request's JobTag.
    latency = time.monotonic() - started
    left = ctx.time_left()
    budget = 10.0 if left is None else max(left - 60, 10.0)
    tail = time.monotonic() + min(max(latency, 10.0), budget)
    while time.monotonic() < tail:
        received += _notes(sqs, url)
    refused = [n for n in received if n.get("JobTag") == "queue-arn"]
    assert not refused, f"{len(refused)} status(es) arrived for the refused request's JobTag"
    assert all(n.get("JobId") in job_ids and n.get("JobTag") == "topic-arn" for n in received), (
        f"every status on the queue belongs to a job naming the topic; got {received!r}")
    for note in received:
        assert note.get("Status") == "SUCCEEDED", f"notified status {note.get('Status')!r}"
        assert note.get("API") == "StartDocumentTextDetection", f"notified API {note.get('API')!r}"
        assert note.get("DocumentLocation") == {"S3ObjectName": "in/receipt.pdf", "S3Bucket": bucket}, (
            f"notified document {note.get('DocumentLocation')!r}, expected the check's object")
    # The notified job is a real one: its results hold recognized lines of text.
    result = textract.get_document_text_detection(JobId=received[0]["JobId"])
    lines = [b.get("Text") for b in result["Blocks"] if b["BlockType"] == "LINE"]
    assert result["JobStatus"] == "SUCCEEDED", f"the notified job reports {result['JobStatus']!r}"
    assert lines and all(isinstance(t, str) and t.strip() for t in lines), (
        f"the notified job's results hold LINE blocks {lines!r}, expected non-empty text")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
