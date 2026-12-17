"""get-document-analysis-forms-blocks-carry-key-and-value-entity-types."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-document-analysis-forms-blocks-carry-key-and-value-entity-types"
GROUP = "cross-service"
SERVICES = ["sqs", "textract"]

_JOB_WAIT_S = 600
_LABEL = "forms-entity-types"
_LINES = ("Invoice Number: 4471", "Ship To: Harbor Dock")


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


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:eventing",
      "concern:representation", "dp:api", "plane:data")
def run(ctx) -> None:
    """Once the queue holds the FORMS job's SUCCEEDED status, GetDocumentAnalysis returns each
    printed field as a KEY_VALUE_SET pair whose EntityTypes is KEY or VALUE, the KEY's words being
    the label and its VALUE's words the text after it; LINE and WORD blocks carry no EntityTypes.

    Reference: https://docs.aws.amazon.com/textract/latest/dg/async-analyzing-with-sqs.html
    Reference: https://docs.aws.amazon.com/textract/latest/dg/how-it-works-kvp.html
    """
    iam = ctx.client("iam")
    s3 = ctx.client("s3")
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")
    textract = ctx.client("textract")
    name = ctx.unique_name("sim2real-xsvc-tfet")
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
    key = "incoming/invoice.pdf"
    s3.put_object(Bucket=bucket, Key=key, Body=_one_page_pdf(_LINES),
                  ContentType="application/pdf")

    # fixed-wait: a new role's trust and inline policy expose no condition to poll before use
    time.sleep(10)
    job_id = textract.start_document_analysis(
        DocumentLocation={"S3Object": {"Bucket": bucket, "Name": key}},
        FeatureTypes=["FORMS"],
        JobTag="invoice-fields",
        NotificationChannel={"SNSTopicArn": topic_arn, "RoleArn": role_arn},
    )["JobId"]
    assert re.fullmatch(r"[a-zA-Z0-9_-]{1,64}", job_id), (
        f"StartDocumentAnalysis JobId shape: {job_id!r}")

    status, others = _await_notice(ctx, sqs, queue_url, job_id)
    assert others == [], f"the queue carried statuses for other jobs: {others!r}"
    assert (status.get("Status"), status.get("API")) == ("SUCCEEDED", "StartDocumentAnalysis"), (
        f"completion status in the queue: {status!r}")

    blocks = []
    page = textract.get_document_analysis(JobId=job_id)
    assert page["JobStatus"] == "SUCCEEDED", f"GetDocumentAnalysis JobStatus: {page['JobStatus']!r}"
    blocks.extend(page["Blocks"])
    while page.get("NextToken"):
        page = textract.get_document_analysis(JobId=job_id, NextToken=page["NextToken"])
        blocks.extend(page["Blocks"])
    by_id = {b["Id"]: b for b in blocks}

    def words_of(block: dict) -> str:
        ids = [i for r in block.get("Relationships", []) if r["Type"] == "CHILD" for i in r["Ids"]]
        return " ".join(by_id[i]["Text"] for i in ids if by_id[i]["BlockType"] == "WORD")

    plain = [b for b in blocks if b["BlockType"] in ("LINE", "WORD") and "EntityTypes" in b]
    assert plain == [], f"LINE/WORD blocks carrying EntityTypes: {plain!r}"
    kv = [b for b in blocks if b["BlockType"] == "KEY_VALUE_SET"]
    kinds = sorted(tuple(b.get("EntityTypes", [])) for b in kv)
    assert set(kinds) == {("KEY",), ("VALUE",)}, (
        f"EntityTypes of the KEY_VALUE_SET blocks: {kinds!r}")
    pairs = {}
    for key_block in (b for b in kv if b["EntityTypes"] == ["KEY"]):
        value_ids = [i for r in key_block.get("Relationships", []) if r["Type"] == "VALUE"
                     for i in r["Ids"]]
        assert len(value_ids) == 1, f"KEY block VALUE relationships: {key_block.get('Relationships')!r}"
        value_block = by_id[value_ids[0]]
        assert value_block["EntityTypes"] == ["VALUE"], (
            f"the block a KEY points at is typed {value_block.get('EntityTypes')!r}")
        pairs[words_of(key_block)] = words_of(value_block)
    assert pairs, "no KEY block linked to a VALUE block"
    blank = {k: v for k, v in pairs.items() if not k.strip() or not v.strip()}
    assert blank == {}, f"KEY/VALUE pairs with empty text: {blank!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
