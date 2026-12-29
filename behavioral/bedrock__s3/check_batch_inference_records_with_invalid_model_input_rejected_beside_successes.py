"""batch-inference-records-with-invalid-model-input-rejected-beside-successes."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-inference-records-with-invalid-model-input-rejected-beside-successes"
GROUP = "data-plane"
SERVICES = ["bedrock", "s3"]

# A public catalog text embedding model that serves in-Region batch inference here.
_MODEL_ID = "amazon.titan-embed-text-v2:0"
# The job accepts no fewer records than this documented minimum.
_TOTAL = 100
# Titan Text Embeddings V2 accepts 256, 512 or 1024 dimensions; 7 is none of them.
_BAD_DIMENSIONS = 7
_BAD_IDS = ("defect-a", "defect-b", "defect-c")
_FINAL = frozenset({"Completed", "PartiallyCompleted", "Failed", "Stopped", "Expired"})
_JOB_WAIT_S = 1700


def _teardown(undo, *not_found):
    """A cleanup that raises unless undo() succeeds or fails with one of the not-found codes."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return run_undo


def _own_bucket(ctx, s3):
    name = ctx.unique_name("sim2real-xsvc-brerr-").lower()
    where = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}
    }
    s3.create_bucket(Bucket=name, **where)

    def _empty_then_delete():
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=name):
            for item in page.get("Contents", []):
                s3.delete_object(Bucket=name, Key=item["Key"])
        s3.delete_bucket(Bucket=name)

    ctx.on_cleanup(_teardown(_empty_then_delete, "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return name


def _batch_role(ctx, iam, bucket):
    """A role Bedrock assumes for this account only, allowed to read and write the one bucket."""
    name = ctx.unique_name("sim2real-xsvc-brerr-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "bedrock.amazonaws.com"},
            "Action": "sts:AssumeRole",
            "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
        }],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    access = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": ["s3:GetObject", "s3:PutObject", "s3:ListBucket"],
            "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"],
        }],
    }
    iam.put_role_policy(RoleName=name, PolicyName="batch-io", PolicyDocument=json.dumps(access))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="batch-io"), "NoSuchEntity"))
    return arn


def _submit(bedrock, request):
    """CreateModelInvocationJob, retried only while the new role is not yet assumable."""
    pause = 2.0
    for attempt in range(8):
        try:
            return bedrock.create_model_invocation_job(**request)["jobArn"]
        except ClientError as exc:
            err = exc.response["Error"]
            not_yet = err["Code"] == "ValidationException" and "role" in err.get("Message", "").lower()
            if not not_yet or attempt == 7:
                raise
            time.sleep(pause)
            pause = min(pause * 2, 20.0)
    raise AssertionError("unreachable")


def _drain(bedrock, arn):
    """Stop the job if it is still running, then wait until it reaches a final status."""
    status = bedrock.get_model_invocation_job(jobIdentifier=arn)["status"]
    if status not in _FINAL and status != "Stopping":
        try:
            bedrock.stop_model_invocation_job(jobIdentifier=arn)
        except ClientError as exc:
            # A job that finished between the read and the stop refuses the stop; only that is done.
            now = bedrock.get_model_invocation_job(jobIdentifier=arn)["status"]
            if exc.response["Error"]["Code"] != "ValidationException" or now not in _FINAL:
                raise
    pause, limit = 2.0, time.monotonic() + 600
    while bedrock.get_model_invocation_job(jobIdentifier=arn)["status"] not in _FINAL:
        if time.monotonic() > limit:
            raise AssertionError("batch job still not in a final status when cleanup gave up")
        time.sleep(pause)
        pause = min(pause * 1.5, 20.0)


def _await_final(ctx, bedrock, arn):
    left = ctx.time_left()
    budget = _JOB_WAIT_S if left is None else max(5.0, min(_JOB_WAIT_S, left - 30.0))
    limit, pause = time.monotonic() + budget, 2.0
    while True:
        job = bedrock.get_model_invocation_job(jobIdentifier=arn)
        if job["status"] in _FINAL:
            return job
        if time.monotonic() > limit:
            raise AssertionError(f"job still {job['status']!r} after {budget:.0f}s")
        time.sleep(pause)
        pause = min(pause * 1.5, 30.0)


def _prompt(rid):
    return f"Inventory line {rid} for the spring catalogue."


@tags("axis:rejection", "cap:c3", "cap:c4", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """Records whose modelInput the model refuses come back as error rows beside the records
    that succeed, and the manifest and the job's own counters count both kinds exactly.

    Reference: https://docs.aws.amazon.com/bedrock/latest/userguide/batch-inference-results.html
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    bedrock = ctx.client("bedrock")

    bucket = _own_bucket(ctx, s3)
    good_ids = [f"fine-{n:03d}" for n in range(_TOTAL - len(_BAD_IDS))]
    bodies = {rid: {"inputText": _prompt(rid), "dimensions": 256} for rid in good_ids}
    bodies.update({rid: {"inputText": _prompt(rid), "dimensions": _BAD_DIMENSIONS}
                   for rid in _BAD_IDS})
    lines = [json.dumps({"recordId": rid, "modelInput": body}) for rid, body in bodies.items()]
    s3.put_object(Bucket=bucket, Key="in/mixed.jsonl", Body="\n".join(lines).encode("utf-8"))
    role_arn = _batch_role(ctx, iam, bucket)

    job_name = ctx.unique_name("sim2real-xsvc-brerr-")
    arn = _submit(bedrock, {
        "jobName": job_name,
        "roleArn": role_arn,
        "modelId": _MODEL_ID,
        "inputDataConfig": {"s3InputDataConfig": {"s3Uri": f"s3://{bucket}/in/mixed.jsonl"}},
        "outputDataConfig": {"s3OutputDataConfig": {"s3Uri": f"s3://{bucket}/out/"}},
        "tags": [{"key": "sim2real", "value": CHECK}],
    })
    ctx.on_cleanup(lambda job_arn=arn: _drain(bedrock, job_arn))
    shape = rf"arn:aws[-a-z]*:bedrock:{re.escape(ctx.region)}:{ctx.account}:model-invocation-job/[a-z0-9]{{12}}"
    assert re.fullmatch(shape, arn), f"jobArn {arn!r} does not have the documented form"

    job = _await_final(ctx, bedrock, arn)
    assert job["status"] == "Completed", (
        f"expected a job with some refused records to end Completed, got {job['status']!r}: "
        f"{job.get('message')!r}"
    )
    job_id = arn.rsplit("/", 1)[1]
    out_key = f"out/{job_id}/mixed.jsonl.out"
    raw = s3.get_object(Bucket=bucket, Key=out_key)["Body"].read().decode("utf-8")
    rows = [json.loads(line) for line in raw.splitlines() if line.strip()]
    got_ids = sorted(r.get("recordId") for r in rows)
    assert got_ids == sorted(bodies), (
        f"expected one output row per input record ({_TOTAL}), got {len(rows)} rows, "
        f"first ids {got_ids[:3]!r}"
    )

    refused = {r["recordId"]: r for r in rows if "error" in r}
    assert sorted(refused) == sorted(_BAD_IDS), (
        f"expected error rows for exactly {sorted(_BAD_IDS)!r}, got {sorted(refused)!r}"
    )
    message = ("Malformed input request: #: only 1 subschema matches out of 2, "
               "please reformat your input and try again.")
    for rid, row in sorted(refused.items()):
        err = row["error"]
        got = (err.get("errorCode"), err.get("errorMessage"), err.get("retryable"), err.get("expired"))
        assert got == (400, message, False, False), (
            f"record {rid!r}: expected error (400, {message!r}, not retryable, not expired), got {err!r}"
        )
        assert "modelOutput" not in row, f"record {rid!r} carries modelOutput beside its error: {row!r}"
        assert row.get("modelInput") == bodies[rid], (
            f"record {rid!r}: expected its own modelInput echoed, got {row.get('modelInput')!r}"
        )

    for row in rows:
        rid = row["recordId"]
        if rid in refused:
            continue
        vector = (row.get("modelOutput") or {}).get("embedding")
        assert isinstance(vector, list) and len(vector) == 256, (
            f"record {rid!r}: expected a 256-value embedding, got {str(row)[:200]!r}"
        )
        assert row.get("modelInput") == bodies[rid], (
            f"record {rid!r}: expected its own modelInput echoed, got {row.get('modelInput')!r}"
        )

    want = {"totalRecordCount": _TOTAL, "processedRecordCount": _TOTAL,
            "successRecordCount": _TOTAL - len(_BAD_IDS), "errorRecordCount": len(_BAD_IDS)}
    manifest = json.loads(
        s3.get_object(Bucket=bucket, Key=f"out/{job_id}/manifest.json.out")["Body"].read())
    in_manifest = {k: manifest.get(k) for k in want}
    assert in_manifest == want, f"expected manifest counts {want!r}, got {manifest!r}"
    on_job = {k: job.get(k) for k in want}
    assert on_job == want, f"expected GetModelInvocationJob counters {want!r}, got {on_job!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
