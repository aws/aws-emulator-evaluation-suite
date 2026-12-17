"""batch-inference-reads-only-the-object-its-input-uri-names."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-inference-reads-only-the-object-its-input-uri-names"
GROUP = "data-plane"
SERVICES = ["bedrock", "s3"]

# A public catalog embedding model id that serves in-Region batch inference in us-west-2.
_MODEL = "amazon.titan-embed-text-v2:0"
# Batch inference refuses a job with fewer records than this fixed minimum.
_RECORDS = 100
_TERMINAL = ("Completed", "PartiallyCompleted", "Failed", "Stopped", "Expired")


def _guarded(undo, *gone_codes):
    """Cleanup that runs undo() and raises on any failure except the resource's not-found codes."""

    def _run():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return _run


def _left(ctx, cap):
    remaining = ctx.time_left()
    return cap if remaining is None else max(1.0, min(cap, remaining - 20.0))


def _records(tag):
    """The exact modelInput bodies written for each recordId of one input file."""
    return {
        f"{tag}{n:04d}": {
            "inputText": f"Catalogue entry {tag}{n:04d} for the reading list.",
            "dimensions": 256,
        }
        for n in range(_RECORDS)
    }


def _jsonl(records):
    lines = [json.dumps({"recordId": rid, "modelInput": body}) for rid, body in records.items()]
    return "\n".join(lines).encode("utf-8")


def _make_bucket(ctx, s3):
    name = ctx.unique_name("sim2real-xsvc-brin-").lower()
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=name)
    else:
        s3.create_bucket(Bucket=name, CreateBucketConfiguration={"LocationConstraint": ctx.region})

    def _empty_and_delete():
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=name):
            keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
            if keys:
                errors = s3.delete_objects(Bucket=name, Delete={"Objects": keys}).get("Errors")
                if errors:
                    raise RuntimeError(f"{len(errors)} object(s) not deleted: {errors[:2]!r}")
        s3.delete_bucket(Bucket=name)

    ctx.on_cleanup(_guarded(_empty_and_delete, "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return name


def _make_role(ctx, iam, bucket):
    name = ctx.unique_name("sim2real-xsvc-brin-role-")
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
    ctx.on_cleanup(_guarded(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    access = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": ["s3:ListBucket"], "Resource": [f"arn:aws:s3:::{bucket}"]},
            {
                "Effect": "Allow",
                "Action": ["s3:GetObject", "s3:PutObject"],
                "Resource": [f"arn:aws:s3:::{bucket}/*"],
            },
        ],
    }
    iam.put_role_policy(RoleName=name, PolicyName="batch-io", PolicyDocument=json.dumps(access))
    ctx.on_cleanup(_guarded(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="batch-io"), "NoSuchEntity"))
    return arn


def _submit(ctx, bedrock, **request):
    """CreateModelInvocationJob, retried only while the new role is still propagating."""
    for attempt in range(10):
        try:
            return bedrock.create_model_invocation_job(**request)["jobArn"]
        except ClientError as exc:
            err = exc.response["Error"]
            propagating = err["Code"] == "AccessDeniedException" or (
                err["Code"] == "ValidationException" and "role" in err.get("Message", "").lower()
            )
            if not propagating or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    raise AssertionError("unreachable")


def _stop_and_settle(bedrock, job_arn):
    """Stop the job unless it is already terminal, then wait for a terminal status."""
    status = bedrock.get_model_invocation_job(jobIdentifier=job_arn)["status"]
    if status not in _TERMINAL and status != "Stopping":
        try:
            bedrock.stop_model_invocation_job(jobIdentifier=job_arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationException":
                raise
    deadline = time.monotonic() + 600
    while bedrock.get_model_invocation_job(jobIdentifier=job_arn)["status"] not in _TERMINAL:
        if time.monotonic() > deadline:
            raise AssertionError("batch job did not reach a terminal status during cleanup")
        time.sleep(2)


def _wait_terminal(ctx, bedrock, job_arn):
    deadline = time.monotonic() + _left(ctx, 1700.0)
    while True:
        job = bedrock.get_model_invocation_job(jobIdentifier=job_arn)
        if job["status"] in _TERMINAL:
            return job
        if time.monotonic() > deadline:
            raise AssertionError(f"batch job still {job['status']!r} when the wait ran out")
        time.sleep(2)


def _embedding_defect(line):
    """None for a record whose modelOutput is a Titan V2 embedding of 256 numbers; else why not."""
    if "error" in line:
        return f"record carries error {str(line['error'])[:120]!r}"
    output = line.get("modelOutput")
    if not isinstance(output, dict):
        return f"modelOutput is {output!r}"[:160]
    values = output.get("embedding")
    if not isinstance(values, list):
        return f"embedding is {type(values).__name__}, not a list"
    if len(values) != 256:
        return f"embedding has {len(values)} values"
    if any(isinstance(v, bool) or not isinstance(v, (int, float)) for v in values):
        return "embedding has a value that is not a number"
    tokens = output.get("inputTextTokenCount")
    if isinstance(tokens, bool) or not isinstance(tokens, int) or tokens <= 0:
        return f"inputTextTokenCount is {tokens!r}"
    return None


def _keys(s3, bucket, prefix):
    found = []
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=prefix):
        found.extend(o["Key"] for o in page.get("Contents", []))
    return found


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A batch job whose input s3Uri names one object reads exactly that object's records.

    A sibling object in the same folder is never read, and each output record carries the
    modelInput its recordId had in the named object and a 256-dimension embedding of it.
    Reference: https://docs.aws.amazon.com/bedrock/latest/userguide/batch-inference-results.html
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    bedrock = ctx.client("bedrock")

    bucket = _make_bucket(ctx, s3)
    chosen = _records("K")
    sibling = _records("Z")
    s3.put_object(Bucket=bucket, Key="feed/chosen.jsonl", Body=_jsonl(chosen))
    s3.put_object(Bucket=bucket, Key="feed/sibling.jsonl", Body=_jsonl(sibling))
    role_arn = _make_role(ctx, iam, bucket)

    job_arn = _submit(
        ctx,
        bedrock,
        jobName=ctx.unique_name("sim2real-xsvc-brin-"),
        roleArn=role_arn,
        modelId=_MODEL,
        inputDataConfig={"s3InputDataConfig": {"s3Uri": f"s3://{bucket}/feed/chosen.jsonl"}},
        outputDataConfig={"s3OutputDataConfig": {"s3Uri": f"s3://{bucket}/answers/"}},
        tags=[{"key": "sim2real", "value": CHECK}],
    )
    ctx.on_cleanup(lambda arn=job_arn: _stop_and_settle(bedrock, arn))

    job = _wait_terminal(ctx, bedrock, job_arn)
    assert job["status"] == "Completed", (
        f"expected the job to finish Completed, got {job['status']!r}: {job.get('message')!r}"
    )

    job_id = job_arn.rsplit("/", 1)[-1]
    written = _keys(s3, bucket, "answers/")
    results = [k for k in written if k.endswith(".jsonl.out")]
    assert results == [f"answers/{job_id}/chosen.jsonl.out"], (
        f"expected one result file named after the chosen input, got {sorted(written)!r}"
    )

    body = s3.get_object(Bucket=bucket, Key=results[0])["Body"].read().decode("utf-8")
    lines = [json.loads(line) for line in body.splitlines() if line.strip()]
    seen = {line["recordId"]: line for line in lines}
    assert len(lines) == len(seen), f"expected one line per recordId, got {len(lines)} lines"
    assert set(seen) == set(chosen), (
        f"expected exactly the chosen object's {len(chosen)} recordIds; "
        f"missing {sorted(set(chosen) - set(seen))[:3]!r}, extra {sorted(set(seen) - set(chosen))[:3]!r}"
    )
    mismatched = [rid for rid, line in seen.items() if line.get("modelInput") != chosen[rid]]
    assert not mismatched, (
        f"expected each modelInput to equal the bytes written for its recordId, "
        f"{len(mismatched)} differ, first {mismatched[:1]!r}: {seen[mismatched[0]].get('modelInput')!r}"
    )
    verdicts = {rid: _embedding_defect(line) for rid, line in seen.items()}
    failed = {rid: why for rid, why in verdicts.items() if why}
    assert not failed, (
        f"expected a 256-dimension embedding and a positive inputTextTokenCount on every record, "
        f"{len(failed)} differ, first {min(failed.items())!r}"
    )

    manifest = json.loads(
        s3.get_object(Bucket=bucket, Key=f"answers/{job_id}/manifest.json.out")["Body"].read()
    )
    assert manifest.get("totalRecordCount") == len(chosen), (
        f"expected totalRecordCount {len(chosen)} (the sibling's records excluded), got {manifest!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
