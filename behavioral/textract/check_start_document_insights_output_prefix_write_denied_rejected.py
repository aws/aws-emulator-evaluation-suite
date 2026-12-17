"""start-document-insights-output-prefix-write-denied-rejected."""
from __future__ import annotations

import io
import json
import time
import uuid
from urllib.parse import urlparse

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-document-insights-output-prefix-write-denied-rejected"
GROUP = "document-insights"
SERVICES = ["textract"]

_JOB_S = 900.0

_SCHEMA = {
    "class": "ShelfTag",
    "description": "A warehouse shelf tag that carries a bin code",
    "properties": {
        "BinCode": {
            "type": "string",
            "inferenceType": "explicit",
            "description": "The code printed after the words Bin code",
        }
    },
}


def _tag_pdf(lines: list[str]) -> bytes:
    """One US-letter PDF page printing ``lines`` in Times, one under another."""
    text = " ".join(f"({line}) '" for line in lines)
    stream = f"BT /Tm1 26 Tf 30 TL 100 690 Td {text} ET"
    objs = [
        "<< /Type /Catalog /Pages 2 0 R >>",
        "<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R "
        "/Resources << /Font << /Tm1 5 0 R >> >> >>",
        f"<< /Length {len(stream)} >>\nstream\n{stream}\nendstream",
        "<< /Type /Font /Subtype /Type1 /BaseFont /Times-Roman >>",
    ]
    pdf = io.BytesIO()
    pdf.write(b"%PDF-1.4\n")
    where = []
    for idx, obj in enumerate(objs, start=1):
        where.append(pdf.tell())
        pdf.write(f"{idx} 0 obj\n{obj}\nendobj\n".encode())
    xref_at = pdf.tell()
    pdf.write(f"xref\n0 {len(objs) + 1}\n0000000000 65535 f \n".encode())
    pdf.write("".join(f"{off:010d} 00000 n \n" for off in where).encode())
    pdf.write(
        f"trailer\n<< /Size {len(objs) + 1} /Root 1 0 R >>\nstartxref\n{xref_at}\n%%EOF\n".encode()
    )
    return pdf.getvalue()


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


def _purge(s3, bucket: str) -> None:
    """Delete every object in ``bucket``, then the bucket and with it its policy."""
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        batch = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if batch:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": batch, "Quiet": True})
    s3.delete_bucket(Bucket=bucket)


def _keys_under(s3, bucket: str, prefix: str) -> list[str]:
    pages = s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=prefix)
    return sorted(o["Key"] for page in pages for o in page.get("Contents", []))


def _terminal(tx, job_arn: str, budget_s: float) -> dict:
    """GetDocumentInsights for ``job_arn`` once the job has ended."""
    stop_at = time.monotonic() + budget_s
    pause = 1.0
    while True:
        seen = tx.get_document_insights(JobArn=job_arn)
        if seen["Status"] in ("SUCCEEDED", "FAILED", "PARTIAL_SUCCESS"):
            return seen
        if time.monotonic() > stop_at:
            raise AssertionError(f"job still {seen['Status']!r} after {budget_s:.0f}s")
        time.sleep(pause)
        pause = min(pause * 2, 15.0)  # poll-interval: an insights job runs for minutes


def _refused_start(tx, budget_s: float, **request) -> tuple[str, str]:
    """``(code, message)`` StartDocumentInsights answers; an accepted job is waited out, then raises."""
    try:
        job = tx.start_document_insights(**request)
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    ended = _terminal(tx, job["JobArn"], budget_s)
    raise AssertionError(
        f"the start into the write-denied prefix was accepted; the job ended {ended['Status']!r}"
    )


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:negative-classes",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """StartDocumentInsights checks it can write under the output prefix: one a bucket policy
    denies is refused with AccessDeniedException and gets no object, while an allowed prefix
    gets the access-check object and the job runs to SUCCEEDED.

    Reference: https://docs.aws.amazon.com/textract/latest/dg/security_iam_troubleshoot.html
    """
    s3 = ctx.client("s3")
    tx = ctx.client("textract")
    bucket = ctx.unique_name("sim2real-behav-txwr-").lower()

    # S3 refuses a LocationConstraint that names us-east-1, its default Region.
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(
            Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region}
        )
    ctx.on_cleanup(_teardown(lambda b=bucket: _purge(s3, b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_object(
        Bucket=bucket, Key="source/shelf.pdf", ContentType="application/pdf",
        Body=_tag_pdf(["AISLE 7 SHELF TAG", "Bin code: QX-4471", "Zone: North"]),
    )
    s3.put_bucket_policy(
        Bucket=bucket,
        Policy=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{
                "Sid": "NoWritesUnderLocked",
                "Effect": "Deny",
                "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
                "Action": "s3:PutObject",
                "Resource": f"arn:aws:s3:::{bucket}/locked/*",
            }],
        }),
    )

    created = tx.create_blueprint(
        BlueprintName=ctx.unique_name("sim2real-behav-shelf-"),
        Schema=json.dumps(_SCHEMA),
        ClientRequestToken=str(uuid.uuid4()),
        Tags={"sim2real": CHECK},
    )
    blueprint = created["BlueprintArn"]
    ctx.on_cleanup(
        _teardown(lambda a=blueprint: tx.delete_blueprint(BlueprintArn=a),
                  "ResourceNotFoundException")
    )
    left = ctx.time_left()
    left = _JOB_S + 120.0 if left is None else left
    budget = max(60.0, min(_JOB_S, left - 90.0))
    source = {"S3Uri": f"s3://{bucket}/source/shelf.pdf"}

    refused = _refused_start(
        tx, budget,
        InputConfiguration=source,
        OutputConfiguration={"S3Uri": f"s3://{bucket}/locked/results"},
        Blueprints=[{"BlueprintArn": blueprint}],
        Tags={"sim2real": CHECK},
    )
    assert refused == (
        "AccessDeniedException", "Access Denied. Check S3 URIs and read/write permissions."
    ), f"the start into the write-denied prefix answered {refused!r}"

    job = tx.start_document_insights(
        InputConfiguration=source,
        OutputConfiguration={"S3Uri": f"s3://{bucket}/open/results"},
        Blueprints=[{"BlueprintArn": blueprint}],
        Tags={"sim2real": CHECK},
    )
    ended = _terminal(tx, job["JobArn"], budget)
    assert ended["Status"] == "SUCCEEDED", (
        f"the job into the allowed prefix ended {ended['Status']!r}: {ended.get('ErrorType')!r}"
    )
    meta_key = urlparse(ended["OutputConfiguration"]["S3Uri"]).path[1:]
    written = _keys_under(s3, bucket, "open/results/")
    assert meta_key in written, f"job metadata {meta_key!r} missing from {written!r}"
    assert any(k.endswith("/.s3_access_check") for k in written), (
        f"no access-check object under the allowed prefix: {written!r}"
    )
    meta = json.loads(s3.get_object(Bucket=bucket, Key=meta_key)["Body"].read())
    custom = urlparse(meta["output_metadata"][0]["segment_metadata"][0]["custom_path"]).path[1:]
    result = json.loads(s3.get_object(Bucket=bucket, Key=custom)["Body"].read())
    assert result["matched_blueprint"]["arn"] == blueprint, "the result names another blueprint"
    assert "4471" in str(result["inference_result"].get("BinCode")), (
        f"BinCode extracted: {result['inference_result']!r}"
    )

    locked = _keys_under(s3, bucket, "locked/")
    assert locked == [], f"the refused start left objects under the denied prefix: {locked!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
