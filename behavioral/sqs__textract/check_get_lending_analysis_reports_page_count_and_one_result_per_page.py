"""get-lending-analysis-reports-page-count-and-one-result-per-page."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-lending-analysis-reports-page-count-and-one-result-per-page"
GROUP = "cross-service"
SERVICES = ["sqs", "textract"]

_JOB_WAIT_S = 900
_LABEL = "lending-pages"
_PAGES = (
    ("PAY STATEMENT", "Employee: Jordan Lee", "Net Pay: 2,140.00"),
    ("BANK STATEMENT", "Account Holder: Jordan Lee", "Closing Balance: 9,310.55"),
)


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


def _pdf_pages(pages: tuple[tuple[str, ...], ...]) -> bytes:
    """A PDF with one Letter page per entry of ``pages``, each line set in 22 pt Helvetica."""
    count = len(pages)
    font_ref = 3 + 2 * count
    objects = [b"<< /Type /Catalog /Pages 2 0 R >>"]
    kids = " ".join(f"{3 + 2 * i} 0 R" for i in range(count))
    objects.append(f"<< /Type /Pages /Count {count} /Kids [{kids}] >>".encode())
    for i, lines in enumerate(pages):
        text = ["BT", "/Fh 22 Tf", "72 690 Td", "30 TL"]
        text += [f"({line}) Tj T*" for line in lines]
        text.append("ET")
        stream = "\n".join(text).encode("latin-1")
        objects.append(
            f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents {4 + 2 * i} 0 R "
            f"/Resources << /Font << /Fh {font_ref} 0 R >> >> >>".encode())
        objects.append(b"<< /Length " + str(len(stream)).encode() + b" >>\nstream\n" + stream
                       + b"\nendstream")
    objects.append(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica "
                   b"/Encoding /WinAnsiEncoding >>")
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



@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:eventing",
      "concern:representation", "dp:api", "plane:data")
def run(ctx) -> None:
    """After the queue receives a two-page lending job's SUCCEEDED status, GetLendingAnalysis read
    one result at a time reports DocumentMetadata.Pages 2 on every answer and Results holding
    exactly pages 1 and 2, each with a PageClassification PageType and an Extractions list.

    Reference: https://docs.aws.amazon.com/textract/latest/dg/async-using-lending.html
    Reference: https://docs.aws.amazon.com/textract/latest/dg/lending-response-objects.html
    """
    iam = ctx.client("iam")
    s3 = ctx.client("s3")
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")
    textract = ctx.client("textract")
    name = ctx.unique_name("sim2real-xsvc-tlpg")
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
    key = "loans/packet.pdf"
    s3.put_object(Bucket=bucket, Key=key, Body=_pdf_pages(_PAGES), ContentType="application/pdf")

    request = {
        "DocumentLocation": {"S3Object": {"Bucket": bucket, "Name": key}},
        "JobTag": "packet",
        "NotificationChannel": {"SNSTopicArn": topic_arn, "RoleArn": role_arn},
    }
    # fixed-wait: a new role's trust and inline policy expose no condition to poll before use
    time.sleep(10)
    job_id = textract.start_lending_analysis(**request)["JobId"]
    assert re.fullmatch(r"[a-zA-Z0-9_-]{1,64}", job_id), (
        f"StartLendingAnalysis JobId shape: {job_id!r}")

    status, others = _await_notice(ctx, sqs, queue_url, job_id)
    assert others == [], f"the queue carried statuses for other jobs: {others!r}"
    assert (status.get("Status"), status.get("API")) == ("SUCCEEDED", "StartLendingAnalysis"), (
        f"completion status in the queue: {status!r}")

    answers = [textract.get_lending_analysis(JobId=job_id, MaxResults=1)]
    while answers[-1].get("NextToken") and len(answers) <= len(_PAGES) + 1:
        answers.append(textract.get_lending_analysis(
            JobId=job_id, MaxResults=1, NextToken=answers[-1]["NextToken"]))
    assert "NextToken" not in answers[-1], f"pagination did not end after {len(answers)} reads"
    statuses = [a["JobStatus"] for a in answers]
    assert set(statuses) == {"SUCCEEDED"}, f"JobStatus across reads: {statuses!r}"
    counts = [a["DocumentMetadata"]["Pages"] for a in answers]
    assert set(counts) == {len(_PAGES)}, f"DocumentMetadata.Pages across reads: {counts!r}"
    sizes = [len(a["Results"]) for a in answers]
    assert all(size <= 1 for size in sizes), f"results per read with MaxResults 1: {sizes!r}"
    results = [r for a in answers for r in a["Results"]]
    pages = sorted(r["Page"] for r in results)
    assert pages == list(range(1, len(_PAGES) + 1)), f"result pages: {pages!r}"
    for result in results:
        kinds = result["PageClassification"]["PageType"]
        assert kinds and all(isinstance(k.get("Value"), str) and k["Value"] for k in kinds), (
            f"page {result['Page']} PageType: {kinds!r}")
        assert isinstance(result["Extractions"], list), (
            f"page {result['Page']} Extractions: {result.get('Extractions')!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
