"""batch-inference-writes-results-under-job-id-in-output-uri."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-inference-writes-results-under-job-id-in-output-uri"
GROUP = "data-plane"
SERVICES = ["bedrock", "s3"]

# A public catalog embedding model id that serves in-Region batch inference in us-west-2.
_MODEL_ID = "amazon.titan-embed-text-v2:0"
# The fixed minimum number of records a batch inference job accepts.
_COUNT = 100
_DONE = {"Completed", "PartiallyCompleted", "Failed", "Stopped", "Expired"}


def _undo(fn, *absent):
    """A teardown that raises unless fn() succeeds or fails with one of the absent codes."""

    def _go():
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in absent:
                raise

    return _go


def _bucket(ctx, s3):
    name = ctx.unique_name("sim2real-xsvc-brout-").lower()
    config = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}
    }
    s3.create_bucket(Bucket=name, **config)

    def _drop():
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=name):
            for obj in page.get("Versions", []) + page.get("DeleteMarkers", []):
                s3.delete_object(Bucket=name, Key=obj["Key"], VersionId=obj["VersionId"])
        s3.delete_bucket(Bucket=name)

    ctx.on_cleanup(_undo(_drop, "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return name


def _service_role(ctx, iam, bucket):
    role = ctx.unique_name("sim2real-xsvc-brout-role-")
    assume = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "bedrock.amazonaws.com"},
            "Action": "sts:AssumeRole",
            "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
        }],
    }
    arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(assume),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_undo(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    grant = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": ["s3:GetObject", "s3:PutObject", "s3:ListBucket"],
            "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"],
        }],
    }
    iam.put_role_policy(RoleName=role, PolicyName="io", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_undo(lambda: iam.delete_role_policy(RoleName=role, PolicyName="io"),
                         "NoSuchEntity"))
    return arn


def _create(bedrock, request):
    """Create the job, backing off only while the new role is not yet assumable."""
    for attempt in range(10):
        try:
            return bedrock.create_model_invocation_job(**request)["jobArn"]
        except ClientError as exc:
            err = exc.response["Error"]
            settling = err["Code"] == "AccessDeniedException" or (
                err["Code"] == "ValidationException" and "role" in err.get("Message", "").lower()
            )
            if not settling or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    raise AssertionError("unreachable")


def _finish(bedrock, arn):
    """Stop a job still running and wait until it reports a terminal status."""
    if bedrock.get_model_invocation_job(jobIdentifier=arn)["status"] not in _DONE | {"Stopping"}:
        try:
            bedrock.stop_model_invocation_job(jobIdentifier=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationException":
                raise
    limit = time.monotonic() + 600
    while bedrock.get_model_invocation_job(jobIdentifier=arn)["status"] not in _DONE:
        if time.monotonic() > limit:
            raise AssertionError("batch job never reached a terminal status in cleanup")
        time.sleep(2)


def _shape_problem(row):
    """What keeps one result row from being a 256-dimension embedding answer; empty when none."""
    if "error" in row:
        return f"error field present: {str(row['error'])[:120]!r}"
    answer = row.get("modelOutput")
    vector = answer.get("embedding") if isinstance(answer, dict) else None
    if not (isinstance(vector, list) and len(vector) == 256):
        return f"modelOutput has no 256-length embedding: {str(answer)[:120]!r}"
    if not all(type(v) in (int, float) for v in vector):
        return "embedding contains a non-numeric entry"
    used = answer.get("inputTextTokenCount")
    if type(used) is not int or used < 1:
        return f"inputTextTokenCount is {used!r}"
    return ""


def _settled(ctx, bedrock, arn):
    left = ctx.time_left()
    budget = 1700.0 if left is None else max(1.0, min(1700.0, left - 20.0))
    limit = time.monotonic() + budget
    while True:
        job = bedrock.get_model_invocation_job(jobIdentifier=arn)
        if job["status"] in _DONE:
            return job
        if time.monotonic() > limit:
            raise AssertionError(f"job status still {job['status']!r} after {budget:.0f}s")
        time.sleep(2)


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A completed batch job writes <s3Uri><jobId>/<input>.out and manifest.json.out into the
    output s3Uri and nothing outside it; each record echoes its input text beside a 256-dimension
    embedding, and the manifest counts agree with the records written.

    Reference: https://docs.aws.amazon.com/bedrock/latest/userguide/batch-inference-results.html
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    bedrock = ctx.client("bedrock")

    bucket = _bucket(ctx, s3)
    ids = [f"row-{i:03d}" for i in range(_COUNT)]
    payload = "\n".join(
        json.dumps({
            "recordId": rid,
            "modelInput": {"inputText": f"Shipment note {rid}.", "dimensions": 256},
        })
        for rid in ids
    )
    s3.put_object(Bucket=bucket, Key="source/prompts.jsonl", Body=payload.encode("utf-8"))
    role_arn = _service_role(ctx, iam, bucket)

    out_uri = f"s3://{bucket}/landing/run-a/"
    arn = _create(bedrock, {
        "jobName": ctx.unique_name("sim2real-xsvc-brout-"),
        "roleArn": role_arn,
        "modelId": _MODEL_ID,
        "inputDataConfig": {"s3InputDataConfig": {"s3Uri": f"s3://{bucket}/source/prompts.jsonl"}},
        "outputDataConfig": {"s3OutputDataConfig": {"s3Uri": out_uri}},
        "tags": [{"key": "sim2real", "value": CHECK}],
    })
    ctx.on_cleanup(lambda job_arn=arn: _finish(bedrock, job_arn))

    job = _settled(ctx, bedrock, arn)
    assert job["status"] == "Completed", f"job ended {job['status']!r}: {job.get('message')!r}"
    echoed = job["outputDataConfig"]["s3OutputDataConfig"]["s3Uri"]
    assert echoed == out_uri, f"expected the job to report output s3Uri {out_uri!r}, got {echoed!r}"

    job_id = arn.rsplit("/", 1)[-1]
    folder = f"landing/run-a/{job_id}/"
    everything = []
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        everything.extend(o["Key"] for o in page.get("Contents", []))
    stray = [k for k in everything if k != "source/prompts.jsonl" and not k.startswith(folder)]
    assert not stray, f"expected every output under {folder!r}, found outside it: {stray!r}"
    for expected in (f"{folder}prompts.jsonl.out", f"{folder}manifest.json.out"):
        assert expected in everything, f"expected {expected!r} among outputs, got {everything!r}"

    raw = s3.get_object(Bucket=bucket, Key=f"{folder}prompts.jsonl.out")["Body"].read()
    rows = [json.loads(line) for line in raw.decode("utf-8").splitlines() if line.strip()]
    got_ids = sorted(r["recordId"] for r in rows)
    assert got_ids == ids, f"expected recordIds {ids[:2]!r}..{ids[-1]!r}, got {got_ids[:3]!r} ({len(got_ids)})"
    texts = {rid: f"Shipment note {rid}." for rid in ids}
    echoed_wrong = [r["recordId"] for r in rows
                    if r.get("modelInput") != {"inputText": texts[r["recordId"]], "dimensions": 256}]
    assert not echoed_wrong, (
        f"expected each row's modelInput to be the text written for its recordId, "
        f"{len(echoed_wrong)} differ, first {echoed_wrong[:1]!r}"
    )
    errored = [(r["recordId"], _shape_problem(r)) for r in rows if _shape_problem(r)]
    assert not errored, (
        f"expected every row to hold a 256-length embedding and a positive inputTextTokenCount "
        f"and no error, {len(errored)} differ, first {errored[0]!r}"
    )

    manifest = json.loads(s3.get_object(Bucket=bucket, Key=f"{folder}manifest.json.out")["Body"].read())
    counts = {k: manifest.get(k) for k in
              ("totalRecordCount", "processedRecordCount", "successRecordCount", "errorRecordCount")}
    assert counts == {"totalRecordCount": _COUNT, "processedRecordCount": _COUNT,
                      "successRecordCount": _COUNT, "errorRecordCount": 0}, (
        f"expected manifest counts for {_COUNT} successful records, got {manifest!r}"
    )
    assert manifest.get("inputTokenCount", 0) > 0, (
        f"expected a positive inputTokenCount in the manifest, got {manifest!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
