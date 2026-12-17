"""batch-inference-input-key-s3-stores-with-equals-sign-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-inference-input-key-s3-stores-with-equals-sign-rejected"
GROUP = "validation"
SERVICES = ["bedrock", "s3"]

# A public catalog embedding model id that serves in-Region batch inference in us-west-2.
_MODEL = "amazon.titan-embed-text-v2:0"
_MIN_RECORDS = 100
_FINAL = ("Completed", "PartiallyCompleted", "Failed", "Stopped", "Expired")
_URI_RULE = (
    "1 validation error detected: Value at 'inputDataConfig.s3InputDataConfig.s3Uri' failed to "
    "satisfy constraint: Member must satisfy regular expression pattern: "
    "s3://[a-z0-9][-.a-z0-9]{1,61}[a-z0-9](?:/[-!_*'().a-z0-9A-Z]+(?:/[-!_*'().a-z0-9A-Z]+)*)?/?"
)


def _safe(undo, *missing):
    def _call():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return _call


def _refusal(call):
    """(code, message) of the error call() raises; a success is itself a failure."""
    try:
        call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError("expected CreateModelInvocationJob to refuse the key, but it was accepted")


def _accept(bedrock, request):
    for attempt in range(10):
        try:
            return bedrock.create_model_invocation_job(**request)["jobArn"]
        except ClientError as exc:
            err = exc.response["Error"]
            role_not_ready = err["Code"] == "AccessDeniedException" or (
                err["Code"] == "ValidationException" and "role" in err.get("Message", "").lower()
            )
            if not role_not_ready or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    raise AssertionError("unreachable")


def _halt(bedrock, arn):
    """Stop the accepted job and wait for its terminal status before its role or bucket go."""
    if bedrock.get_model_invocation_job(jobIdentifier=arn)["status"] not in _FINAL + ("Stopping",):
        try:
            bedrock.stop_model_invocation_job(jobIdentifier=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationException":
                raise
    end = time.monotonic() + 600
    while bedrock.get_model_invocation_job(jobIdentifier=arn)["status"] not in _FINAL:
        if time.monotonic() > end:
            raise AssertionError("accepted job did not reach a terminal status during cleanup")
        time.sleep(2)


def _until_final(ctx, bedrock, arn):
    """Poll the accepted job, within the time the run has left, until it reports a final status."""
    left = ctx.time_left()
    end = time.monotonic() + (1700.0 if left is None else max(1.0, min(1700.0, left - 30.0)))
    while True:
        job = bedrock.get_model_invocation_job(jobIdentifier=arn)
        if job["status"] in _FINAL:
            return job
        if time.monotonic() > end:
            raise AssertionError(f"accepted job still {job['status']!r} when the wait ran out")
        time.sleep(2)


def _output_fault(row):
    """Why one output row is not a 256-dimension embedding result, or None when it is one."""
    if "error" in row:
        return f"error {str(row['error'])[:120]!r}"
    out = row.get("modelOutput")
    if not isinstance(out, dict):
        return f"modelOutput is {type(out).__name__}"
    vector = out.get("embedding")
    if not isinstance(vector, list) or len(vector) != 256:
        return f"embedding is not a 256-item list: {str(vector)[:60]!r}"
    if not all(isinstance(x, (int, float)) and not isinstance(x, bool) for x in vector):
        return "embedding holds a non-number"
    count = out.get("inputTextTokenCount")
    if not isinstance(count, int) or isinstance(count, bool) or count < 1:
        return f"inputTextTokenCount is {count!r}"
    return None


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """S3 stores a key containing '=' and serves its bytes back, but CreateModelInvocationJob
    refuses an input s3Uri naming it; the same records under a key with '-' in its place are
    accepted, and that job writes one 256-dimension embedding per record.
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    bedrock = ctx.client("bedrock")

    bucket = ctx.unique_name("sim2real-xsvc-breq-").lower()
    where = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}
    }
    s3.create_bucket(Bucket=bucket, **where)

    def _wipe():
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for obj in page.get("Contents", []):
                s3.delete_object(Bucket=bucket, Key=obj["Key"])
        s3.delete_bucket(Bucket=bucket)

    ctx.on_cleanup(_safe(_wipe, "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    body = "\n".join(
        json.dumps({"recordId": f"q{i:03d}",
                    "modelInput": {"inputText": f"Ledger line {i}.", "dimensions": 256}})
        for i in range(_MIN_RECORDS)
    ).encode("utf-8")
    refused_key, legal_key = "batches/shard=1.jsonl", "batches/shard-1.jsonl"
    s3.put_object(Bucket=bucket, Key=refused_key, Body=body)
    s3.put_object(Bucket=bucket, Key=legal_key, Body=body)
    stored = s3.get_object(Bucket=bucket, Key=refused_key)["Body"].read()
    assert stored == body, (
        f"expected S3 to return the {len(body)} bytes written at the '=' key, got {len(stored)} bytes"
    )

    role = ctx.unique_name("sim2real-xsvc-breq-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "bedrock.amazonaws.com"},
        "Action": "sts:AssumeRole",
        "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
    }]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_safe(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    rights = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": ["s3:GetObject", "s3:PutObject", "s3:ListBucket"],
        "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"],
    }]}
    iam.put_role_policy(RoleName=role, PolicyName="rw", PolicyDocument=json.dumps(rights))
    ctx.on_cleanup(_safe(lambda: iam.delete_role_policy(RoleName=role, PolicyName="rw"),
                         "NoSuchEntity"))

    name = ctx.unique_name("sim2real-xsvc-breq-")

    def _request(key):
        return {
            "jobName": name,
            "roleArn": role_arn,
            "modelId": _MODEL,
            "inputDataConfig": {"s3InputDataConfig": {"s3Uri": f"s3://{bucket}/{key}"}},
            "outputDataConfig": {"s3OutputDataConfig": {"s3Uri": f"s3://{bucket}/out/"}},
            "tags": [{"key": "sim2real", "value": CHECK}],
        }

    got = _refusal(lambda: bedrock.create_model_invocation_job(**_request(refused_key)))
    assert got == ("ValidationException", _URI_RULE), (
        f"expected ValidationException with the s3Uri pattern message, got {got!r}"
    )
    listed = bedrock.list_model_invocation_jobs(nameContains=name)["invocationJobSummaries"]
    assert not listed, f"expected no job named {name!r} after the refusal, found {len(listed)}"

    arn = _accept(bedrock, _request(legal_key))
    ctx.on_cleanup(lambda job_arn=arn: _halt(bedrock, job_arn))
    job = bedrock.get_model_invocation_job(jobIdentifier=arn)
    assert job["jobName"] == name, f"expected the accepted job to be {name!r}, got {job['jobName']!r}"
    uri = job["inputDataConfig"]["s3InputDataConfig"]["s3Uri"]
    assert uri == f"s3://{bucket}/{legal_key}", f"expected the legal key as input, got {uri!r}"

    done = _until_final(ctx, bedrock, arn)
    assert done["status"] == "Completed", (
        f"expected the accepted job to finish Completed, got {done['status']!r}: {done.get('message')!r}"
    )
    out_key = f"out/{arn.rsplit('/', 1)[-1]}/shard-1.jsonl.out"
    rows = [json.loads(line) for line in
            s3.get_object(Bucket=bucket, Key=out_key)["Body"].read().decode("utf-8").splitlines()
            if line.strip()]
    sent = {json.loads(line)["recordId"]: json.loads(line)["modelInput"]
            for line in body.decode("utf-8").splitlines()}
    by_id = {row["recordId"]: row for row in rows}
    assert len(rows) == len(by_id) and set(by_id) == set(sent), (
        f"expected one output row per input recordId ({len(sent)}), got {len(rows)} rows "
        f"covering {len(set(by_id) & set(sent))} of them"
    )
    wrong_input = sorted(rid for rid, row in by_id.items() if row.get("modelInput") != sent[rid])
    assert not wrong_input, (
        f"expected each row's modelInput to equal the record read from the '-' key, "
        f"{len(wrong_input)} differ, first {wrong_input[:1]!r}"
    )
    bad_output = {rid: _output_fault(row) for rid, row in by_id.items() if _output_fault(row)}
    assert not bad_output, (
        f"expected every row to carry a 256-number embedding and a positive inputTextTokenCount, "
        f"{len(bad_output)} do not, first {sorted(bad_output.items())[0]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
