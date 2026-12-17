"""transformer-job-acknowledgement-keys-name-input-timestamp-and-type."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "transformer-job-acknowledgement-keys-name-input-timestamp-and-type"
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


def _empty_and_delete(s3, bucket):
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _keys(s3, bucket, prefix):
    pages = s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=prefix)
    return sorted(o["Key"] for page in pages for o in page.get("Contents", []))


def _segments(text):
    """X12 segments by id, split on the separators the ISA header itself declares."""
    element, terminator = text[3], text[105]
    found = {}
    for raw in text.split(terminator):
        fields = raw.strip().split(element)
        if fields[0]:
            found.setdefault(fields[0], []).append(fields)
    return found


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


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Each acknowledgement of a direct transformer job is named after the input file and the run's
    timestamp with a .997 or .TA1 type suffix, and acknowledges the interchange and group it read.

    Reference: https://docs.aws.amazon.com/b2bi/latest/userguide/edi-ack.html
    """
    b2bi = ctx.client("b2bi")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-xsvc-edi-ackname-").lower()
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
        name=ctx.unique_name("sim2real-xsvc-edi-ackname-"),
        inputConversion={"fromFormat": "X12", "formatOptions": {
            "x12": {"transactionSet": "X12_850", "version": "VERSION_4010"}}},
        mapping={"templateLanguage": "JSONATA", "template": "$"},
        tags=[{"Key": "sim2real", "Value": CHECK}],
    )["transformerId"]
    ctx.on_cleanup(_teardown(lambda: b2bi.delete_transformer(transformerId=transformer_id),
                             "ResourceNotFoundException"))
    b2bi.update_transformer(transformerId=transformer_id, status="active")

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
    output_name = output_key.rsplit("/", 1)[-1]
    input_name = _INPUT_KEY.rsplit("/", 1)[-1]
    # <input file>.<UTC timestamp, milliseconds>.<output format>, the transformed document's name.
    named = re.fullmatch(
        re.escape(input_name) + r"\.(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z)\.json",
        output_name)
    assert named, f"the transformed document is named {output_name!r}"
    ack_prefix = f"{_OUTPUT_PREFIX}ACK/"
    functional, interchange = f"{ack_prefix}{output_name}.997", f"{ack_prefix}{output_name}.TA1"
    left = ctx.time_left()
    left = 900.0 if left is None else left
    acks = _poll(lambda: _keys(s3, bucket, ack_prefix),
                 lambda k: {functional, interchange} <= set(k),
                 budget_s=min(120.0, left - 60), what="the job's two acknowledgements")
    pattern = re.compile(re.escape(ack_prefix + input_name)
                         + r"\.\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z\.json\.(997|TA1)")
    misnamed = [k for k in acks if not pattern.fullmatch(k)]
    assert misnamed == [], f"acknowledgement keys outside the naming form: {misnamed!r}"

    ack_997 = s3.get_object(Bucket=bucket, Key=functional)["Body"].read().decode("ascii")
    ack_ta1 = s3.get_object(Bucket=bucket, Key=interchange)["Body"].read().decode("ascii")
    seg_997, seg_ta1 = _segments(ack_997), _segments(ack_ta1)

    # The acknowledgement travels back: its envelope swaps the interchange's sender and receiver.
    isa = seg_997["ISA"][0]
    assert (isa[6].strip(), isa[8].strip()) == ("MAKERWORKS", "BUYERHQ"), (
        f"the 997 envelope runs from {isa[6]!r} to {isa[8]!r}")
    assert [s[1] for s in seg_997["ST"]] == ["997"], f"997 transaction sets: {seg_997['ST']!r}"
    assert seg_997["AK1"] == [["AK1", "PO", "4417"]], f"997 AK1: {seg_997['AK1']!r}"
    assert seg_997["AK2"] == [["AK2", "850", "7731"]], f"997 AK2: {seg_997['AK2']!r}"
    assert seg_997["AK5"] == [["AK5", "A"]], f"997 AK5: {seg_997['AK5']!r}"
    ta1 = seg_ta1["TA1"]
    assert [t[1:5] for t in ta1] == [["000004417", "261109", "0815", "A"]], f"TA1: {ta1!r}"

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
