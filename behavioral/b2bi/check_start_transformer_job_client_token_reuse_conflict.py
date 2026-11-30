"""start-transformer-job-client-token-reuse-conflict."""
from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-transformer-job-client-token-reuse-conflict"
GROUP = "data-plane"
SERVICES = ["b2bi"]

# One X12 4010 purchase order with two line items.
_ORDER = "~\n".join(
    [
        "ISA*00*          *00*          *ZZ*BUYERTKN       *ZZ*VENDORTKN      *240620*1415*U*00401*000000732*0*T*>",
        "GS*PO*BUYERTKN*VENDORTKN*20240620*1415*732*X*004010",
        "ST*850*7320",
        "BEG*00*NE*PO-TKN-0732**20240620",
        "PO1*1*2*EA*4.10**VP*BOLT-M6",
        "PO1*2*8*EA*0.35**VP*NUT-M6",
        "CTT*2",
        "SE*6*7320",
        "GE*1*732",
        "IEA*1*000000732",
    ]
) + "~\n"
_KEY = "inbound/po-0732.x12"
_IN_FLIGHT = (
    "This clientToken has been used for a previous request that is still being processed."
)


def _wait_budget(ctx, reserve_s: float, default_s: float = 900.0) -> float:
    """The time left less ``reserve_s`` for the steps after a wait, but never under half the time left."""
    left = ctx.time_left()
    left = default_s if left is None else left
    return max(left - reserve_s, left / 2)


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


def _accepted(call, budget_s):
    """Run a start that must be accepted; while an earlier attempt with the same token is still in
    flight AWS answers it as a conflict, so wait that answer out, bounded."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            return call()
        except ClientError as exc:
            err = exc.response["Error"]
            if (err["Code"], err.get("Message")) != ("ConflictException", _IN_FLIGHT):
                raise
            if time.monotonic() > deadline:
                raise
        time.sleep(2)


def _empty_and_delete(s3, bucket):
    listed = s3.list_objects_v2(Bucket=bucket)
    for obj in listed.get("Contents", []):
        s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _settle(b2bi, transformer_id, job_id, budget_s):
    """Poll GetTransformerJob until the job is succeeded or failed; a just-started job id may
    read as not found for a moment."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            job = b2bi.get_transformer_job(transformerId=transformer_id, transformerJobId=job_id)
            state = job["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
            job, state = None, "not yet visible"
        if state in ("succeeded", "failed"):
            return job
        if time.monotonic() > deadline:
            raise AssertionError(f"job still {state!r} after {budget_s}s")
        time.sleep(2)


def _listing(s3, bucket, prefix):
    return sorted(o["Key"] for o in s3.list_objects_v2(Bucket=bucket, Prefix=prefix).get("Contents", []))


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """StartTransformerJob refuses a clientToken reused with a different output location as a
    conflict and starts no job: once a later fresh-token job has finished, the bucket holds only
    the input and what the two accepted jobs wrote under their own prefixes.

    Reference: https://docs.aws.amazon.com/b2bi/latest/APIReference/API_StartTransformerJob.html
    """
    b2bi = ctx.client("b2bi")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-b2bi-tkn-")
    # us-east-1 is the one Region where CreateBucket takes no LocationConstraint.
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_gone_ok(lambda: _empty_and_delete(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    access = {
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
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps(access))
    s3.put_object(Bucket=bucket, Key=_KEY, Body=_ORDER.encode())

    made = b2bi.create_transformer(
        name=ctx.unique_name("sim2real-b2bi-tkn-"),
        inputConversion={
            "fromFormat": "X12",
            "formatOptions": {"x12": {"transactionSet": "X12_850", "version": "VERSION_4010"}},
        },
        mapping={"templateLanguage": "JSONATA", "template": "$"},
        tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    tid = made["transformerId"]
    ctx.on_cleanup(_gone_ok(lambda t=tid: b2bi.delete_transformer(transformerId=t), "ResourceNotFoundException"))
    b2bi.update_transformer(transformerId=tid, status="active")

    def start(prefix, token):
        return b2bi.start_transformer_job(
            inputFile={"bucketName": bucket, "key": _KEY},
            outputLocation={"bucketName": bucket, "key": prefix},
            transformerId=tid,
            clientToken=token,
        )

    token = str(uuid.uuid4())
    budget = min(180.0, _wait_budget(ctx, 60))
    first = _accepted(lambda: start("first/", token), 30.0)
    done = _settle(b2bi, tid, first["transformerJobId"], budget)
    assert done["status"] == "succeeded", f"job ended {done['status']!r}: {done.get('message')!r}"
    first_out = [f["key"] for f in done.get("outputFiles", [])]
    assert first_out and all(k.startswith("first/") for k in first_out), (
        f"the first job reported output outside its prefix: {first_out!r}"
    )

    # Same token, same request: answered with the job it already started.
    # The token can read as in flight for a while after its job succeeded.
    replay = _accepted(lambda: start("first/", token), 150.0)
    assert replay["transformerJobId"] == first["transformerJobId"], (
        f"replaying the identical request returned a different job id "
        f"(lengths {len(replay['transformerJobId'])} and {len(first['transformerJobId'])})"
    )

    # Same token, different output location: refused. This prefix is written by no accepted job.
    got = _refusal(lambda: start("conflict/", token))
    want = ("ConflictException", "This clientToken has been used with a different request.")
    assert got == want, f"token reused with another output location: expected {want!r}, got {got!r}"

    # A fresh token is accepted and runs its own job, started after the refused request.
    other = str(uuid.uuid4())
    fresh = _accepted(lambda: start("second/", other), 30.0)
    assert fresh["transformerJobId"] != first["transformerJobId"], "a fresh token reused the old job"
    later = _settle(b2bi, tid, fresh["transformerJobId"], budget)
    assert later["status"] == "succeeded", f"job ended {later['status']!r}: {later.get('message')!r}"
    fresh_out = [f["key"] for f in later.get("outputFiles", [])]
    assert fresh_out and all(k.startswith("second/") for k in fresh_out), (
        f"the fresh-token job reported output outside its prefix: {fresh_out!r}"
    )
    texts = [s3.get_object(Bucket=bucket, Key=k)["Body"].read().decode() for k in fresh_out]
    assert any("PO-TKN-0732" in t for t in texts), f"no output carries the order number: {texts!r}"

    # A job the refused request had started would have run alongside the fresh one and written
    # under its own prefix by now.
    assert _listing(s3, bucket, "conflict/") == [], (
        f"the refused request wrote output: {_listing(s3, bucket, 'conflict/')!r}"
    )
    held = _listing(s3, bucket, "")
    stray = [k for k in held if k != _KEY and not k.startswith(("first/", "second/"))]
    assert stray == [], f"objects outside the two accepted jobs' prefixes: {stray!r}"
    missing = sorted(set(first_out + fresh_out) - set(held))
    assert missing == [], f"reported output files absent from the bucket: {missing!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
