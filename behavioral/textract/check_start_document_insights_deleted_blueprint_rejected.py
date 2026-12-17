"""start-document-insights-deleted-blueprint-rejected."""
from __future__ import annotations

import json
import time
import uuid
from urllib.parse import urlparse

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-document-insights-deleted-blueprint-rejected"
GROUP = "document-insights"
SERVICES = ["textract"]

_JOB_BUDGET_S = 900

_SCHEMA = {
    "class": "MeterReading",
    "description": "A utility meter card with a meter number",
    "properties": {
        "MeterNumber": {
            "type": "string",
            "inferenceType": "explicit",
            "description": "The number printed after the label Meter",
        }
    },
}


def _card(lines: list[str]) -> bytes:
    """Bytes of a single-page PDF whose content stream prints ``lines`` top to bottom."""
    ops = " ".join(f"({line}) Tj T*" for line in lines)
    content = f"BT /F1 22 Tf 90 680 Td 32 TL {ops} ET"
    bodies = [
        "<< /Type /Catalog /Pages 2 0 R >>",
        "<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
        "/Resources << /Font << /F1 5 0 R >> >> /Contents 4 0 R >>",
        f"<< /Length {len(content)} >>\nstream\n{content}\nendstream",
        "<< /Type /Font /Subtype /Type1 /BaseFont /Courier >>",
    ]
    data = bytearray(b"%PDF-1.4\n")
    starts = []
    for n, body in enumerate(bodies, start=1):
        starts.append(len(data))
        data += f"{n} 0 obj\n{body}\nendobj\n".encode()
    table_at = len(data)
    data += f"xref\n0 {len(bodies) + 1}\n0000000000 65535 f \n".encode()
    data += b"".join(f"{at:010d} 00000 n \n".encode() for at in starts)
    data += (
        f"trailer\n<< /Size {len(bodies) + 1} /Root 1 0 R >>\n"
        f"startxref\n{table_at}\n%%EOF\n"
    ).encode()
    return bytes(data)


def _gone_ok(undo, *not_found: str):
    """Wrap ``undo`` so only the listed not-found codes count as already deleted."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return call


def _drop_bucket(s3, bucket: str) -> None:
    """Remove all objects of ``bucket`` page by page, then the bucket itself."""
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        batch = [{"Key": item["Key"]} for item in page.get("Contents", [])]
        if batch:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": batch, "Quiet": True})
    s3.delete_bucket(Bucket=bucket)


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the refusal ``fn`` raises; a success raises AssertionError."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the start was accepted, expected a refusal: {answer!r}")


def _keys(s3, bucket: str, prefix: str) -> list[str]:
    pages = s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=prefix)
    return [item["Key"] for page in pages for item in page.get("Contents", [])]


def _job_done(tx, job_arn: str, budget_s: float) -> dict:
    """The job's GetDocumentInsights answer once it is no longer IN_PROGRESS."""
    give_up = time.monotonic() + budget_s
    pause = 1.0
    while True:
        answer = tx.get_document_insights(JobArn=job_arn)
        if answer["Status"] != "IN_PROGRESS":
            return answer
        if time.monotonic() > give_up:
            raise AssertionError(f"control job not finished within {budget_s:.0f}s")
        time.sleep(pause)
        pause = min(pause * 2, 15.0)  # poll-interval: a job runs for minutes, back off from 1 s


def _blueprint_gone(tx, arn: str, budget_s: float = 60.0) -> tuple[str, str]:
    """``(code, message)`` of GetBlueprint once the deleted blueprint is no longer readable."""
    give_up = time.monotonic() + budget_s
    while True:
        try:
            tx.get_blueprint(BlueprintArn=arn)
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
        if time.monotonic() > give_up:
            raise AssertionError(f"deleted blueprint still readable after {budget_s:.0f}s")
        time.sleep(1.0)


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """StartDocumentInsights naming a deleted blueprint is refused and writes no output, while
    the same start with a live blueprint runs to SUCCEEDED and extracts with that blueprint.
    """
    s3 = ctx.client("s3")
    tx = ctx.client("textract")
    bucket = ctx.unique_name("sim2real-behav-txr-").lower()

    # us-east-1 is the S3 default Region, which refuses a LocationConstraint naming it.
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(
            Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region}
        )
    ctx.on_cleanup(_gone_ok(lambda b=bucket: _drop_bucket(s3, b), "NoSuchBucket"))
    s3.put_bucket_tagging(
        Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]}
    )
    s3.put_object(
        Bucket=bucket,
        Key="docs/meter.pdf",
        Body=_card(["METER CARD", "Meter: MTR-55813", "Reading: 0042"]),
        ContentType="application/pdf",
    )
    source = {"S3Uri": f"s3://{bucket}/docs/meter.pdf"}

    arns = {}
    for role in ("live", "gone"):
        made = tx.create_blueprint(
            BlueprintName=ctx.unique_name(f"sim2real-behav-{role}-"),
            Schema=json.dumps(_SCHEMA),
            ClientRequestToken=str(uuid.uuid4()),
            Tags={"sim2real": CHECK},
        )
        arns[role] = made["BlueprintArn"]
        ctx.on_cleanup(
            _gone_ok(
                lambda a=made["BlueprintArn"]: tx.delete_blueprint(BlueprintArn=a),
                "ResourceNotFoundException",
            )
        )

    tx.delete_blueprint(BlueprintArn=arns["gone"])
    gone = _blueprint_gone(tx, arns["gone"])
    assert gone == ("ResourceNotFoundException", "The requested blueprint was not found."), (
        f"reading the deleted blueprint answered {gone!r}"
    )

    refused = _refusal(
        lambda: tx.start_document_insights(
            InputConfiguration=source,
            OutputConfiguration={"S3Uri": f"s3://{bucket}/refused"},
            Blueprints=[{"BlueprintArn": arns["gone"]}],
            Tags={"sim2real": CHECK},
        )
    )
    # AWS answers a deleted blueprint as it answers one the caller may not use.
    assert refused == (
        "AccessDeniedException",
        "Not authorized to use the blueprint or it does not exist.",
    ), f"starting a job with the deleted blueprint answered {refused!r}"

    started = tx.start_document_insights(
        InputConfiguration=source,
        OutputConfiguration={"S3Uri": f"s3://{bucket}/control"},
        Blueprints=[{"BlueprintArn": arns["live"]}],
        Tags={"sim2real": CHECK},
    )
    budget = max(60.0, min(float(_JOB_BUDGET_S), (ctx.time_left() or _JOB_BUDGET_S) - 60.0))
    done = _job_done(tx, started["JobArn"], budget)
    assert done["Status"] == "SUCCEEDED", (
        f"the control job with the live blueprint ended {done['Status']!r}"
        f" ({done.get('ErrorType')!r})"
    )
    meta_key = urlparse(done["OutputConfiguration"]["S3Uri"]).path[1:]
    meta = json.loads(s3.get_object(Bucket=bucket, Key=meta_key)["Body"].read())
    result_key = urlparse(
        meta["output_metadata"][0]["segment_metadata"][0]["custom_path"]
    ).path[1:]
    result = json.loads(s3.get_object(Bucket=bucket, Key=result_key)["Body"].read())
    assert result["matched_blueprint"]["arn"] == arns["live"], (
        "the control job's result names a blueprint other than the live one"
    )

    leaked = _keys(s3, bucket, "refused")
    assert leaked == [], f"the refused start still wrote output: {leaked!r}"
    control = _keys(s3, bucket, "control/")
    assert meta_key in control and result_key in control, (
        f"control output keys {control!r} miss the metadata or result object"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
