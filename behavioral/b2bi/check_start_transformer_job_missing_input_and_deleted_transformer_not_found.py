"""start-transformer-job-missing-input-and-deleted-transformer-not-found."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-transformer-job-missing-input-and-deleted-transformer-not-found"
GROUP = "data-plane"
SERVICES = ["b2bi"]

# One X12 4010 purchase order with a single line item.
_ORDER = "~\n".join(
    [
        "ISA*00*          *00*          *ZZ*SENDERQX       *ZZ*RECEIVERQX     *240315*0930*U*00401*000000417*0*T*>",
        "GS*PO*SENDERQX*RECEIVERQX*20240315*0930*417*X*004010",
        "ST*850*4170",
        "BEG*00*NE*PO-QX-5521**20240315",
        "PO1*1*3*EA*9.25**VP*PART-QX-88",
        "CTT*1",
        "SE*5*4170",
        "GE*1*417",
        "IEA*1*000000417",
    ]
) + "~\n"
_KEY = "orders/po-5521.x12"


def _gone_ok(undo, *codes):
    """A teardown that treats only the given not-found codes as already deleted."""

    def _run():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return _run


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a success raises AssertionError."""
    try:
        answer = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _empty_and_delete(s3, bucket):
    listed = s3.list_objects_v2(Bucket=bucket)
    for obj in listed.get("Contents", []):
        s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _job_outcome(b2bi, transformer_id, job_id, budget_s):
    """Poll GetTransformerJob until the job is succeeded or failed."""
    deadline = time.monotonic() + budget_s
    while True:
        job = b2bi.get_transformer_job(transformerId=transformer_id, transformerJobId=job_id)
        if job["status"] in ("succeeded", "failed"):
            return job
        if time.monotonic() > deadline:
            raise AssertionError(f"job still {job['status']!r} after {budget_s}s")
        time.sleep(2)


def _keys(s3, bucket, prefix):
    return sorted(o["Key"] for o in s3.list_objects_v2(Bucket=bucket, Prefix=prefix).get("Contents", []))


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """StartTransformerJob is refused as not found for each resource it names: an absent input
    object, then a deleted transformer. One identical request between them runs a job, which both
    restores the first refusal and is the control that pins the second to the delete.

    Reference: https://docs.aws.amazon.com/b2bi/latest/APIReference/API_StartTransformerJob.html
    """
    b2bi = ctx.client("b2bi")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-b2bi-gone-")
    # us-east-1 is the one Region where CreateBucket takes no LocationConstraint.
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_gone_ok(lambda: _empty_and_delete(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    grant = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "b2bi.amazonaws.com"},
                "Action": ["s3:GetObject", "s3:GetObjectAttributes", "s3:PutObject", "s3:ListBucket"],
                "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"],
                "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
            }
        ],
    }
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps(grant))

    created = b2bi.create_transformer(
        name=ctx.unique_name("sim2real-b2bi-gone-"),
        inputConversion={
            "fromFormat": "X12",
            "formatOptions": {"x12": {"transactionSet": "X12_850", "version": "VERSION_4010"}},
        },
        mapping={"templateLanguage": "JSONATA", "template": "$"},
        tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    tid = created["transformerId"]
    ctx.on_cleanup(_gone_ok(lambda t=tid: b2bi.delete_transformer(transformerId=t), "ResourceNotFoundException"))
    b2bi.update_transformer(transformerId=tid, status="active")

    def start(prefix):
        return b2bi.start_transformer_job(
            inputFile={"bucketName": bucket, "key": _KEY},
            outputLocation={"bucketName": bucket, "key": prefix},
            transformerId=tid,
        )

    # The input object is not uploaded yet: the job is refused and writes nothing.
    got = _refusal(lambda: start("early/"))
    want = ("ResourceNotFoundException", f"The S3 object s3://{bucket}/{_KEY} does not exist")
    assert got == want, f"start with no input object: expected {want!r}, got {got!r}"
    assert _keys(s3, bucket, "") == [], f"a refused job left objects: {_keys(s3, bucket, '')!r}"

    # Restored: with the object uploaded, the identical request runs a job that writes output.
    s3.put_object(Bucket=bucket, Key=_KEY, Body=_ORDER.encode())
    first = start("early/")
    done = _job_outcome(b2bi, tid, first["transformerJobId"], min(180.0, ctx.time_left() - 60))
    assert done["status"] == "succeeded", f"job ended {done['status']!r}: {done.get('message')!r}"
    reported = [f["key"] for f in done.get("outputFiles", [])]
    assert reported and all(k.startswith("early/") for k in reported), (
        f"the job reported output outside its prefix: {reported!r}"
    )
    bodies = [s3.get_object(Bucket=bucket, Key=k)["Body"].read().decode() for k in reported]
    assert any("PO-QX-5521" in b for b in bodies), f"no output carries the order number: {bodies!r}"

    b2bi.delete_transformer(transformerId=tid)
    got = _refusal(lambda: b2bi.get_transformer(transformerId=tid))
    want = ("ResourceNotFoundException", f"Transformer not found with ID {tid}")
    assert got == want, f"reading the deleted transformer: expected {want!r}, got {got!r}"

    got = _refusal(lambda: start("late/"))
    want = ("ResourceNotFoundException", f"No Transformer found with ID {tid}")
    assert got == want, f"start on the deleted transformer: expected {want!r}, got {got!r}"
    assert _keys(s3, bucket, "late/") == [], f"refused job wrote: {_keys(s3, bucket, 'late/')!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
