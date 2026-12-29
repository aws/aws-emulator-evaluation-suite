"""batch-inference-input-folder-is-matched-case-sensitively."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-inference-input-folder-is-matched-case-sensitively"
GROUP = "data-plane"
SERVICES = ["bedrock", "s3"]

# A public catalog text embedding model that serves in-Region batch inference here.
_MODEL_ID = "amazon.titan-embed-text-v2:0"
# The job accepts no fewer records than this documented minimum.
_PER_FOLDER = 100
# Two folders whose names differ only in letter case, each holding a same-named input file.
_NAMED = "Harvest"
_TWIN = "harvest"
_FILE = "batch.jsonl"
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


def _make_bucket(ctx, s3):
    name = ctx.unique_name("sim2real-xsvc-brcase-").lower()
    where = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}
    }
    s3.create_bucket(Bucket=name, **where)

    def _wipe():
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=name):
            for item in page.get("Contents", []):
                s3.delete_object(Bucket=name, Key=item["Key"])
        s3.delete_bucket(Bucket=name)

    ctx.on_cleanup(_teardown(_wipe, "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return name


def _service_role(ctx, iam, bucket):
    """A role Bedrock assumes for this account only, allowed to read and write the one bucket."""
    name = ctx.unique_name("sim2real-xsvc-brcase-role-")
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
    grant = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": ["s3:GetObject", "s3:PutObject", "s3:ListBucket"],
            "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"],
        }],
    }
    iam.put_role_policy(RoleName=name, PolicyName="folder-io", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="folder-io"), "NoSuchEntity"))
    return arn


def _start(bedrock, request):
    """CreateModelInvocationJob, retried only while the new role is not yet assumable."""
    pause = 2.0
    for attempt in range(8):
        try:
            return bedrock.create_model_invocation_job(**request)["jobArn"]
        except ClientError as exc:
            err = exc.response["Error"]
            settling = err["Code"] == "ValidationException" and "role" in err.get("Message", "").lower()
            if not settling or attempt == 7:
                raise
            time.sleep(pause)
            pause = min(pause * 2, 20.0)
    raise AssertionError("unreachable")


def _settle(bedrock, arn):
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


def _finished(ctx, bedrock, arn):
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


def _folder_records(folder, mark):
    return {
        f"{mark}{n:03d}": {"inputText": f"Orchard ledger entry {n} filed under {folder}.",
                           "dimensions": 256}
        for n in range(_PER_FOLDER)
    }


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A batch job whose input s3Uri names a folder reads only the folder whose key case matches
    exactly: a sibling folder differing only in letter case contributes no record.

    Reference: https://docs.aws.amazon.com/bedrock/latest/userguide/batch-inference-data.html
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    bedrock = ctx.client("bedrock")

    bucket = _make_bucket(ctx, s3)
    named = _folder_records(_NAMED, "upper-")
    twin = _folder_records(_TWIN, "lower-")
    for folder, records in ((_NAMED, named), (_TWIN, twin)):
        body = "\n".join(json.dumps({"recordId": rid, "modelInput": m}) for rid, m in records.items())
        s3.put_object(Bucket=bucket, Key=f"{folder}/{_FILE}", Body=body.encode("utf-8"))
    stored = []
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        stored.extend(o["Key"] for o in page.get("Contents", []))
    assert sorted(stored) == sorted([f"{_NAMED}/{_FILE}", f"{_TWIN}/{_FILE}"]), (
        f"expected S3 to keep both case-distinct keys, it lists {stored!r}"
    )
    role_arn = _service_role(ctx, iam, bucket)

    arn = _start(bedrock, {
        "jobName": ctx.unique_name("sim2real-xsvc-brcase-"),
        "roleArn": role_arn,
        "modelId": _MODEL_ID,
        "inputDataConfig": {"s3InputDataConfig": {"s3Uri": f"s3://{bucket}/{_NAMED}/"}},
        "outputDataConfig": {"s3OutputDataConfig": {"s3Uri": f"s3://{bucket}/results/"}},
        "tags": [{"key": "sim2real", "value": CHECK}],
    })
    ctx.on_cleanup(lambda job_arn=arn: _settle(bedrock, job_arn))
    shape = rf"arn:aws[-a-z]*:bedrock:{re.escape(ctx.region)}:{ctx.account}:model-invocation-job/[a-z0-9]{{12}}"
    assert re.fullmatch(shape, arn), f"jobArn {arn!r} does not have the documented form"

    job = _finished(ctx, bedrock, arn)
    assert job["status"] == "Completed", f"job ended {job['status']!r}: {job.get('message')!r}"
    echoed = job["inputDataConfig"]["s3InputDataConfig"]["s3Uri"]
    assert echoed == f"s3://{bucket}/{_NAMED}/", (
        f"expected the job to keep the input s3Uri's case, it reports {echoed!r}"
    )
    job_id = arn.rsplit("/", 1)[1]
    keys = []
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix="results/"):
        keys.extend(o["Key"] for o in page.get("Contents", []))
    outputs = sorted(k for k in keys if k.endswith(".jsonl.out"))
    assert outputs == [f"results/{job_id}/{_FILE}.out"], (
        f"expected one result file for the one matching input file, got {outputs!r}"
    )

    text = s3.get_object(Bucket=bucket, Key=outputs[0])["Body"].read().decode("utf-8")
    rows = [json.loads(x) for x in text.splitlines() if x.strip()]
    got = sorted(r.get("recordId") for r in rows)
    strays = sorted(set(got) & set(twin))
    assert not strays, (
        f"expected no record from {_TWIN!r}/, {len(strays)} came through, first {strays[:2]!r}"
    )
    assert got == sorted(named), (
        f"expected exactly the {len(named)} records of {_NAMED!r}/, got {len(got)}: {got[:3]!r}"
    )
    wrong = [r["recordId"] for r in rows if r.get("modelInput") != named[r["recordId"]]]
    assert not wrong, f"expected each row to echo its {_NAMED!r}/ input, {len(wrong)} differ: {wrong[:2]!r}"

    manifest = json.loads(s3.get_object(
        Bucket=bucket, Key=f"results/{job_id}/manifest.json.out")["Body"].read())
    counts = {k: manifest.get(k) for k in ("totalRecordCount", "successRecordCount", "errorRecordCount")}
    assert counts == {"totalRecordCount": _PER_FOLDER, "successRecordCount": _PER_FOLDER,
                      "errorRecordCount": 0}, (
        f"expected the manifest to count only the {_PER_FOLDER} matching records, got {manifest!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
