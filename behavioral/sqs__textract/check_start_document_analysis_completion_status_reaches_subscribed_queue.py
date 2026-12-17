"""start-document-analysis-completion-status-reaches-subscribed-queue."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-document-analysis-completion-status-reaches-subscribed-queue"
GROUP = "cross-service"
SERVICES = ["sqs", "textract"]

_JOB_WAIT_S = 600
_LABEL = "doc-analysis-notice"
_LINES = ("SHIPPING MANIFEST", "Crate count: 58")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises; only ``not_found`` means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _one_page_pdf(lines: tuple[str, ...]) -> bytes:
    """A Letter page that sets each of ``lines`` in 26 pt Helvetica, one under the other."""
    ops = ["BT", "/Fh 26 Tf", "72 680 Td", "34 TL"]
    for line in lines:
        ops.append(f"({line}) Tj T*")
    ops.append("ET")
    stream = "\n".join(ops).encode("latin-1")
    objects = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Count 1 /Kids [3 0 R] >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R "
        b"/Resources << /Font << /Fh 5 0 R >> >> >>",
        b"<< /Length " + str(len(stream)).encode() + b" >>\nstream\n" + stream + b"\nendstream",
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>",
    ]
    out = b"%PDF-1.4\n"
    offsets = []
    for number, body in enumerate(objects, 1):
        offsets.append(len(out))
        out += f"{number} 0 obj\n".encode() + body + b"\nendobj\n"
    xref = len(out)
    out += f"xref\n0 {len(objects) + 1}\n".encode() + b"0000000000 65535 f \n"
    out += b"".join(f"{o:010d} 00000 n \n".encode() for o in offsets)
    out += (f"trailer\n<< /Root 1 0 R /Size {len(objects) + 1} >>\n"
            f"startxref\n{xref}\n%%EOF\n").encode()
    return out


def _empty_and_drop_bucket(s3, bucket: str) -> None:
    listing = s3.list_object_versions(Bucket=bucket)
    for entry in listing.get("Versions", []) + listing.get("DeleteMarkers", []):
        s3.delete_object(Bucket=bucket, Key=entry["Key"], VersionId=entry["VersionId"])
    s3.delete_bucket(Bucket=bucket)


def _drop_role(iam, role: str) -> None:
    for name in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=name)
    iam.delete_role(RoleName=role)


def _await_notice(ctx, sqs, queue_url: str, job_id: str) -> tuple[dict, list[dict]]:
    """Long-poll the queue until the completion status naming ``job_id`` arrives.

    Returns that status and every other status read on the way.
    """
    others: list[dict] = []
    deadline = time.monotonic() + min(_JOB_WAIT_S, max((ctx.time_left() or _JOB_WAIT_S) - 30, 30))
    while time.monotonic() < deadline:
        got = sqs.receive_message(QueueUrl=queue_url, MaxNumberOfMessages=10, WaitTimeSeconds=10)
        for message in got.get("Messages", []):
            sqs.delete_message(QueueUrl=queue_url, ReceiptHandle=message["ReceiptHandle"])
            status = json.loads(message["Body"])
            if status.get("JobId") == job_id:
                return status, others
            others.append(status)
    raise AssertionError(f"no completion status for the job reached the queue; others: {others!r}")


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:eventing", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """StartDocumentAnalysis publishes its completion status to the channel's topic, and the queue
    subscribed with raw delivery receives it: the JobId, API, JobTag and document location the
    request named, Status SUCCEEDED, after which GetDocumentAnalysis returns the page's text.

    Reference: https://docs.aws.amazon.com/textract/latest/dg/async-notification-payload.html
    Reference: https://docs.aws.amazon.com/textract/latest/dg/api-async-roles.html
    """
    iam = ctx.client("iam")
    s3 = ctx.client("s3")
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")
    textract = ctx.client("textract")
    name = ctx.unique_name("sim2real-xsvc-tdan")
    tag_list = [{"Key": "sim2real", "Value": _LABEL}]

    topic_arn = sns.create_topic(Name=name, Tags=tag_list)["TopicArn"]
    ctx.on_cleanup(_teardown(lambda: sns.delete_topic(TopicArn=topic_arn), "NotFound"))

    role = name[:64]
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "textract.amazonaws.com"},
            "Action": "sts:AssumeRole",
            "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}}}]}),
        Tags=tag_list,
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _drop_role(iam, role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="publish-status", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "sns:Publish", "Resource": topic_arn}]}))

    queue_url = sqs.create_queue(QueueName=name, tags={"sim2real": _LABEL})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=queue_url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(
        QueueUrl=queue_url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    sqs.set_queue_attributes(QueueUrl=queue_url, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "sns.amazonaws.com"},
                       "Action": "sqs:SendMessage", "Resource": queue_arn,
                       "Condition": {"ArnEquals": {"aws:SourceArn": topic_arn}}}]})})
    sub_arn = sns.subscribe(TopicArn=topic_arn, Protocol="sqs", Endpoint=queue_arn,
                            Attributes={"RawMessageDelivery": "true"},
                            ReturnSubscriptionArn=True)["SubscriptionArn"]
    ctx.on_cleanup(_teardown(lambda: sns.unsubscribe(SubscriptionArn=sub_arn), "NotFound"))

    bucket = name.lower()[:63]
    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":  # the S3 default Region refuses an explicit LocationConstraint
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda: _empty_and_drop_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": tag_list})
    key = "incoming/manifest.pdf"
    s3.put_object(Bucket=bucket, Key=key, Body=_one_page_pdf(_LINES),
                  ContentType="application/pdf")

    # fixed-wait: a new role's trust and inline policy expose no condition to poll before use
    time.sleep(10)
    job_id = textract.start_document_analysis(
        DocumentLocation={"S3Object": {"Bucket": bucket, "Name": key}},
        FeatureTypes=["FORMS"],
        JobTag="manifest-run",
        NotificationChannel={"SNSTopicArn": topic_arn, "RoleArn": role_arn},
    )["JobId"]
    assert re.fullmatch(r"[a-zA-Z0-9_-]{1,64}", job_id), (
        f"StartDocumentAnalysis JobId shape: {job_id!r}")

    status, others = _await_notice(ctx, sqs, queue_url, job_id)
    assert others == [], f"the queue carried statuses for other jobs: {others!r}"
    assert status.get("Status") == "SUCCEEDED", f"job status in the notice: {status!r}"
    assert status.get("API") == "StartDocumentAnalysis", f"API in the notice: {status!r}"
    assert status.get("JobTag") == "manifest-run", f"JobTag in the notice: {status!r}"
    assert status.get("DocumentLocation") == {"S3ObjectName": key, "S3Bucket": bucket}, (
        f"document location in the notice: {status.get('DocumentLocation')!r}")
    assert isinstance(status.get("Timestamp"), int) and status["Timestamp"] > 0, (
        f"Timestamp in the notice should be epoch milliseconds: {status.get('Timestamp')!r}")

    result = textract.get_document_analysis(JobId=job_id)
    assert result["JobStatus"] == "SUCCEEDED", f"GetDocumentAnalysis JobStatus: {result['JobStatus']!r}"
    assert result["DocumentMetadata"]["Pages"] == 1, (
        f"pages analysed: {result['DocumentMetadata']!r}")
    lines = [b["Text"] for b in result["Blocks"] if b["BlockType"] == "LINE"]
    assert lines, "the analysed page returned no LINE blocks"
    assert all(t.strip() for t in lines), f"LINE blocks with empty text: {lines!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
