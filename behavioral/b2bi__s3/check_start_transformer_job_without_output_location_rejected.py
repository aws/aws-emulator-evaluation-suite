"""start-transformer-job-without-output-location-rejected."""
from __future__ import annotations

import json
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-transformer-job-without-output-location-rejected"
GROUP = "transformer-jobs"
SERVICES = ["b2bi", "s3"]

_INPUT_KEY = "inbound/po-7731.x12"
_OUTPUT_PREFIX = "converted/"


def _interchange() -> bytes:
    """One X12 4010 interchange holding a single 850 purchase order."""
    isa = "*".join([
        "ISA", "00", " " * 10, "00", " " * 10, "ZZ", "BUYERHQ".ljust(15), "ZZ",
        "MAKERWORKS".ljust(15), "261109", "0815", "U", "00401", "000004417", "0", "T", ">",
    ])
    segments = [
        isa,
        "GS*PO*BUYERHQ*MAKERWORKS*20261109*0815*4417*X*004010",
        "ST*850*7731",
        "BEG*00*NE*PO7731**20261109",
        "N1*BY*NORTHWIND RETAIL",
        "PO1*1*12*CA*8.25**VP*BOLT-M6",
        "CTT*1",
        "SE*6*7731",
        "GE*1*4417",
        "IEA*1*000004417",
    ]
    return ("~\n".join(segments) + "~\n").encode("ascii")


def _teardown(undo, *not_found):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _error(fn):
    """``(code, message)`` of the refusal ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _empty_and_delete(s3, bucket):
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _keys(s3, bucket, prefix):
    pages = s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=prefix)
    return sorted(o["Key"] for page in pages for o in page.get("Contents", []))


def _poll(read, done, *, budget_s, what):
    deadline = time.monotonic() + budget_s
    delay = 1.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s:.0f}s; last read {value!r}")
        time.sleep(delay)
        delay = min(delay * 1.5, 10.0)


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """StartTransformerJob needs an output location as well as the transformer and input file: a
    request without one is refused and writes nothing, and the same request with it succeeds.

    Reference: https://docs.aws.amazon.com/b2bi/latest/userguide/transform-inbound-variations.html
    """
    b2bi = ctx.client("b2bi")
    # The SDK's own required-member check would refuse the request before it is sent.
    raw = ctx.client("b2bi", config=Config(parameter_validation=False))
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-xsvc-edi-noout-").lower()
    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    grant = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "b2bi.amazonaws.com"},
            "Action": ["s3:GetObject", "s3:PutObject", "s3:ListBucket"],
            "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"],
            "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
        }],
    }
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps(grant))
    s3.put_object(Bucket=bucket, Key=_INPUT_KEY, Body=_interchange())

    transformer_id = b2bi.create_transformer(
        name=ctx.unique_name("sim2real-xsvc-edi-noout-"),
        inputConversion={"fromFormat": "X12", "formatOptions": {
            "x12": {"transactionSet": "X12_850", "version": "VERSION_4010"}}},
        mapping={"templateLanguage": "JSONATA", "template": "$"},
        tags=[{"Key": "sim2real", "Value": CHECK}],
    )["transformerId"]
    ctx.on_cleanup(_teardown(lambda: b2bi.delete_transformer(transformerId=transformer_id),
                             "ResourceNotFoundException"))
    b2bi.update_transformer(transformerId=transformer_id, status="active")

    code, message = _error(lambda: raw.start_transformer_job(
        inputFile={"bucketName": bucket, "key": _INPUT_KEY}, transformerId=transformer_id))
    assert code == "ValidationException", f"StartTransformerJob without outputLocation gave {code!r}: {message!r}"
    assert message == (
        "1 validation error detected: Value at 'outputLocation' failed to satisfy constraint: "
        "Member must not be null"), f"StartTransformerJob without outputLocation said {message!r}"
    assert _keys(s3, bucket, "") == [_INPUT_KEY], (
        f"the refused request wrote objects: {_keys(s3, bucket, '')!r}")

    # Control: the identical request naming an output location runs and writes its document there.
    job_id = b2bi.start_transformer_job(
        inputFile={"bucketName": bucket, "key": _INPUT_KEY},
        outputLocation={"bucketName": bucket, "key": _OUTPUT_PREFIX},
        transformerId=transformer_id,
    )["transformerJobId"]
    left = ctx.time_left()
    left = 900.0 if left is None else left
    job = _poll(lambda: b2bi.get_transformer_job(transformerId=transformer_id,
                                                 transformerJobId=job_id),
                lambda j: j["status"] != "running",
                budget_s=min(240.0, left - 60), what="the transformer job's end")
    assert job["status"] == "succeeded", (
        f"the transformer job ended {job['status']!r}: {job.get('message')!r}")
    output_key = job["outputFiles"][0]["key"]
    assert output_key.startswith(_OUTPUT_PREFIX), f"the document was written at {output_key!r}"
    document = s3.get_object(Bucket=bucket, Key=output_key)["Body"].read()
    assert b"PO7731" in document, f"the transformed document lacks the order number: {document[:300]!r}"

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
