"""start-document-insights-docx-input-rejected."""
from __future__ import annotations

import io
import json
import time
import uuid
import zipfile
from urllib.parse import urlparse

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-document-insights-docx-input-rejected"
GROUP = "document-insights"
SERVICES = ["textract"]

_WAIT_S = 900.0
_ROOM = "B-214"

_BLUEPRINT = {
    "class": "RoomPlacard",
    "description": "A door placard that names a meeting room",
    "properties": {
        "RoomNumber": {
            "type": "string",
            "inferenceType": "explicit",
            "description": "The value printed after the words Room number",
        }
    },
}


def _placard_pdf(text_rows: list[str]) -> bytes:
    """A one-page PDF that prints each of ``text_rows`` on its own line in Helvetica."""
    shown = " ".join(f"({row}) Tj 0 -36 Td" for row in text_rows)
    stream = f"BT /Fh 24 Tf 80 700 Td {shown} ET"
    objects = [
        "<< /Type /Catalog /Pages 2 0 R >>",
        "<< /Type /Pages /Count 1 /Kids [3 0 R] >>",
        "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R "
        "/Resources << /Font << /Fh 5 0 R >> >> >>",
        f"<< /Length {len(stream)} >>\nstream\n{stream}\nendstream",
        "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
    ]
    out = io.BytesIO()
    out.write(b"%PDF-1.4\n")
    offsets = []
    for number, body in enumerate(objects, start=1):
        offsets.append(out.tell())
        out.write(f"{number} 0 obj\n{body}\nendobj\n".encode())
    xref = out.tell()
    out.write(f"xref\n0 {len(objects) + 1}\n0000000000 65535 f \n".encode())
    for at in offsets:
        out.write(f"{at:010d} 00000 n \n".encode())
    out.write(
        f"trailer\n<< /Root 1 0 R /Size {len(objects) + 1} >>\nstartxref\n{xref}\n%%EOF\n".encode()
    )
    return out.getvalue()


def _placard_docx(text_rows: list[str]) -> bytes:
    """A minimal Word (DOCX) package holding one paragraph per entry of ``text_rows``."""
    paragraphs = "".join(f"<w:p><w:r><w:t>{row}</w:t></w:r></w:p>" for row in text_rows)
    parts = {
        "[Content_Types].xml": (
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
            '<Default Extension="rels" '
            'ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
            '<Default Extension="xml" ContentType="application/xml"/>'
            '<Override PartName="/word/document.xml" ContentType="application/'
            'vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>'
            "</Types>"
        ),
        "_rels/.rels": (
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
            '<Relationship Id="rId1" Target="word/document.xml" Type="http://schemas.'
            'openxmlformats.org/officeDocument/2006/relationships/officeDocument"/>'
            "</Relationships>"
        ),
        "word/document.xml": (
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
            f"<w:body>{paragraphs}</w:body></w:document>"
        ),
    }
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as package:
        for name, xml in parts.items():
            package.writestr(name, xml)
    return buf.getvalue()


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


def _empty_and_delete(s3, bucket: str) -> None:
    """Delete every object in ``bucket``, then the bucket."""
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys = [{"Key": obj["Key"]} for obj in page.get("Contents", [])]
        if keys:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": keys, "Quiet": True})
    s3.delete_bucket(Bucket=bucket)


def _listed(s3, bucket: str, prefix: str) -> list[str]:
    pages = s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=prefix)
    return sorted(obj["Key"] for page in pages for obj in page.get("Contents", []))


def _finished(tx, job_arn: str, budget_s: float) -> dict:
    """GetDocumentInsights for ``job_arn`` once its status is terminal."""
    stop_at = time.monotonic() + budget_s
    delay = 1.0
    while True:
        status = tx.get_document_insights(JobArn=job_arn)
        if status["Status"] in ("SUCCEEDED", "FAILED", "PARTIAL_SUCCESS"):
            return status
        if time.monotonic() > stop_at:
            raise AssertionError(f"job still {status['Status']!r} after {budget_s:.0f}s")
        time.sleep(delay)
        delay = min(delay * 2, 15.0)  # poll-interval: an insights job runs for minutes


def _start_refusal(tx, budget_s: float, **request) -> tuple[str, str]:
    """``(code, message)`` StartDocumentInsights refuses ``request`` with.

    An accepted start is waited out to a terminal status first, then raises naming that status.
    """
    try:
        job = tx.start_document_insights(**request)
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    ended = _finished(tx, job["JobArn"], budget_s)
    raise AssertionError(
        "StartDocumentInsights accepted the DOCX input; the job ended "
        f"{ended['Status']!r} with {ended.get('ErrorType')!r}: {ended.get('ErrorMessage')!r}"
    )


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """StartDocumentInsights refuses a Word (DOCX) input, which is not a supported file type, and
    starts no job, while the same text as a PDF runs to SUCCEEDED and extracts the field.

    Reference: https://docs.aws.amazon.com/textract/latest/dg/insights-quotas.html
    """
    s3 = ctx.client("s3")
    tx = ctx.client("textract")
    bucket = ctx.unique_name("sim2real-behav-txdocx-").lower()
    rows = ["CONFERENCE SUITE", f"Room number: {_ROOM}", "Capacity: 12"]

    # S3 refuses a LocationConstraint that names us-east-1, its default Region.
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(
            Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region}
        )
    ctx.on_cleanup(_teardown(lambda b=bucket: _empty_and_delete(s3, b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    s3.put_object(
        Bucket=bucket,
        Key="inputs/placard.docx",
        Body=_placard_docx(rows),
        ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    )
    s3.put_object(
        Bucket=bucket, Key="inputs/placard.pdf", Body=_placard_pdf(rows),
        ContentType="application/pdf",
    )

    made = tx.create_blueprint(
        BlueprintName=ctx.unique_name("sim2real-behav-room-"),
        Schema=json.dumps(_BLUEPRINT),
        ClientRequestToken=str(uuid.uuid4()),
        Tags={"sim2real": CHECK},
    )
    blueprint_arn = made["BlueprintArn"]
    ctx.on_cleanup(
        _teardown(
            lambda a=blueprint_arn: tx.delete_blueprint(BlueprintArn=a),
            "ResourceNotFoundException",
        )
    )

    left = ctx.time_left()
    left = _WAIT_S + 120.0 if left is None else left
    budget = max(60.0, min(_WAIT_S, left - 90.0))

    refused = _start_refusal(
        tx,
        budget,
        InputConfiguration={"S3Uri": f"s3://{bucket}/inputs/placard.docx"},
        OutputConfiguration={"S3Uri": f"s3://{bucket}/docx-results"},
        Blueprints=[{"BlueprintArn": blueprint_arn}],
        Tags={"sim2real": CHECK},
    )
    assert refused == ("ValidationException", "The format of the input document isn't supported."), (
        f"StartDocumentInsights on the DOCX input answered {refused!r}"
    )

    started = tx.start_document_insights(
        InputConfiguration={"S3Uri": f"s3://{bucket}/inputs/placard.pdf"},
        OutputConfiguration={"S3Uri": f"s3://{bucket}/pdf-results"},
        Blueprints=[{"BlueprintArn": blueprint_arn}],
        Tags={"sim2real": CHECK},
    )
    ended = _finished(tx, started["JobArn"], budget)
    assert ended["Status"] == "SUCCEEDED", (
        f"the PDF job ended {ended['Status']!r}: {ended.get('ErrorType')!r} "
        f"{ended.get('ErrorMessage')!r}"
    )
    meta_uri = urlparse(ended["OutputConfiguration"]["S3Uri"])
    assert meta_uri.netloc == bucket and meta_uri.path.startswith("/pdf-results/"), (
        f"job metadata location is outside the requested prefix: {meta_uri.geturl()!r}"
    )
    metadata = json.loads(s3.get_object(Bucket=bucket, Key=meta_uri.path[1:])["Body"].read())
    segment = metadata["output_metadata"][0]["segment_metadata"][0]
    result_key = urlparse(segment["custom_path"]).path[1:]
    result = json.loads(s3.get_object(Bucket=bucket, Key=result_key)["Body"].read())
    assert result["matched_blueprint"]["arn"] == blueprint_arn, (
        "the PDF job's result names a blueprint other than the one it was started with"
    )
    fields = result["inference_result"]
    assert set(fields) == {"RoomNumber"}, f"extracted field names: {sorted(fields)!r}"
    assert "214" in str(fields["RoomNumber"]), (
        f"RoomNumber extracted from the PDF: {fields['RoomNumber']!r}, expected {_ROOM!r}"
    )

    written = _listed(s3, bucket, "docx-results/")
    assert not any(key.endswith("job_metadata.json") for key in written), (
        f"the refused DOCX start still produced job output: {written!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
