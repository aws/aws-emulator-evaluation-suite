"""system-logs-for-fgac-job-run-presigned-url."""
from __future__ import annotations

import json
import time
import urllib.parse

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "system-logs-for-fgac-job-run-presigned-url"
GROUP = "jobs"
SERVICES = ["glue"]

_SCRIPT = (
    "from pyspark.sql import SparkSession\n"
    "spark = SparkSession.builder.getOrCreate()\n"
    "print('rows', spark.range(3).count())\n"
)
_ASSUME = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Principal": {"Service": "glue.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }
    ],
}
_GLUE_POLICY = "arn:aws:iam::aws:policy/service-role/AWSGlueServiceRole"
_RUN_DONE = ("SUCCEEDED", "FAILED", "STOPPED", "TIMEOUT", "ERROR", "EXPIRED")


def _tolerate(undo, *codes):
    """Run ``undo``; only the given not-found codes are swallowed."""
    try:
        undo()
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in codes:
            raise


def _until(read, ok, label, budget_s):
    """Poll ``read`` until ``ok`` holds; on timeout raise quoting the last value."""
    deadline = time.monotonic() + budget_s
    gap = 1.0
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() >= deadline:
            raise AssertionError(f"{label}: {value!r} after {budget_s:.0f}s")
        time.sleep(gap)
        gap = min(gap * 1.5, 10.0)


def _cap(ctx, wanted):
    left = ctx.time_left()
    return wanted if left is None else max(20.0, min(wanted, left - 60.0))


def _script_bucket(ctx, s3):
    bucket = ctx.unique_name("sim2real-fgac-job-").lower()
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})

    def _empty_and_delete():
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for obj in page.get("Contents", []):
                s3.delete_object(Bucket=bucket, Key=obj["Key"])
        _tolerate(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket")

    ctx.on_cleanup(_empty_and_delete)
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return bucket


def _job_role(ctx, bucket, caller_arn):
    """The job's runtime role; the caller may assume it too, to prove it has propagated."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-fgac-job-")
    trust = json.loads(json.dumps(_ASSUME))
    trust["Statement"].append(
        {"Effect": "Allow", "Principal": {"AWS": caller_arn}, "Action": "sts:AssumeRole"}
    )
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]

    def _delete():
        _tolerate(lambda: iam.delete_role_policy(RoleName=name, PolicyName="script-and-lf"), "NoSuchEntity")
        _tolerate(lambda: iam.detach_role_policy(RoleName=name, PolicyArn=_GLUE_POLICY), "NoSuchEntity")
        _tolerate(lambda: iam.delete_role(RoleName=name), "NoSuchEntity")

    ctx.on_cleanup(_delete)
    iam.attach_role_policy(RoleName=name, PolicyArn=_GLUE_POLICY)
    iam.put_role_policy(
        RoleName=name,
        PolicyName="script-and-lf",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [
                {"Effect": "Allow", "Action": ["s3:GetObject"], "Resource": f"arn:aws:s3:::{bucket}/*"},
                {"Effect": "Allow", "Action": ["s3:ListBucket"], "Resource": f"arn:aws:s3:::{bucket}"},
                {"Effect": "Allow", "Action": ["lakeformation:GetDataAccess"], "Resource": "*"},
            ],
        }),
    )
    return arn


def _await_propagation(ctx, role_arn, bucket, key):
    """Assume the role and read the script with it, so a run starts only once IAM serves both the
    trust and the inline policy."""
    sts = ctx.client("sts")
    for attempt in range(10):
        try:
            got = sts.assume_role(RoleArn=role_arn, RoleSessionName="propagation", DurationSeconds=900)
            cred = got["Credentials"]
            reader = ctx.client("s3", creds={
                "aws_access_key_id": cred["AccessKeyId"],
                "aws_secret_access_key": cred["SecretAccessKey"],
                "aws_session_token": cred["SessionToken"],
            })
            reader.head_object(Bucket=bucket, Key=key)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in ("AccessDenied", "403") or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))


def _retire_job(glue, job, budget_s):
    """Stop any unfinished run, wait until every run is terminal, then delete the job."""
    try:
        runs = glue.get_job_runs(JobName=job)["JobRuns"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "EntityNotFoundException":
            return
        raise
    live = [r["Id"] for r in runs if r["JobRunState"] not in _RUN_DONE]
    if live:
        glue.batch_stop_job_run(JobName=job, JobRunIds=live)
        for rid in live:
            _until(lambda r=rid: glue.get_job_run(JobName=job, RunId=r)["JobRun"]["JobRunState"],
                   lambda s: s in _RUN_DONE, f"run {rid} stop", budget_s)
    glue.delete_job(JobName=job)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation", "dp:api",
      "plane:data", "depends:aws-managed-policy:AWSGlueServiceRole")
def run(ctx) -> None:
    """GetSystemLogsForJobRun on a finished Lake Formation fine-grained access Spark job run returns
    SystemLogsUrl, a SigV4-presigned HTTPS URL valid for one hour.

    Reference: https://docs.aws.amazon.com/glue/latest/dg/debugging-fgac-jobs-sessions.html
    """
    glue = ctx.client("glue")
    s3 = ctx.client("s3")
    bucket = _script_bucket(ctx, s3)
    s3.put_object(Bucket=bucket, Key="job/main.py", Body=_SCRIPT.encode())
    caller = ctx.client("sts").get_caller_identity()["Arn"]
    role_arn = _job_role(ctx, bucket, caller)
    _await_propagation(ctx, role_arn, bucket, "job/main.py")

    job = ctx.unique_name("sim2real-fgac-job-")
    glue.create_job(
        Name=job,
        Role=role_arn,
        Command={"Name": "glueetl", "ScriptLocation": f"s3://{bucket}/job/main.py", "PythonVersion": "3"},
        GlueVersion="5.0",
        WorkerType="G.1X",
        NumberOfWorkers=4,
        Timeout=15,
        MaxRetries=0,
        DefaultArguments={"--enable-lakeformation-fine-grained-access": "true"},
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(lambda: _retire_job(glue, job, _cap(ctx, 300.0)))

    run_id = glue.start_job_run(JobName=job)["JobRunId"]
    assert run_id and run_id.startswith("jr_"), f"StartJobRun returned run id {run_id!r}"

    final = _until(lambda: glue.get_job_run(JobName=job, RunId=run_id)["JobRun"],
                   lambda r: r["JobRunState"] in _RUN_DONE, f"job run {run_id}", _cap(ctx, 900.0))
    assert final["JobRunState"] == "SUCCEEDED", (
        f"job run ended {final['JobRunState']!r}: {final.get('ErrorMessage')!r}"
    )

    url = glue.get_system_logs_for_job_run(JobName=job, RunId=run_id)["SystemLogsUrl"]
    parts = urllib.parse.urlsplit(url)
    query = urllib.parse.parse_qs(parts.query)
    assert parts.scheme == "https", f"SystemLogsUrl scheme {parts.scheme!r}: {url[:80]!r}"
    assert parts.hostname, f"SystemLogsUrl names no host: {url[:80]!r}"
    assert query.get("X-Amz-Algorithm") == ["AWS4-HMAC-SHA256"], (
        f"SystemLogsUrl is not SigV4-presigned; query keys {sorted(query)!r}"
    )
    expires = query.get("X-Amz-Expires", ["0"])[0]
    # The guide documents one hour; the signer may count it from a second before the answer.
    assert expires.isdigit() and 3540 <= int(expires) <= 3600, (
        f"SystemLogsUrl expires in {expires!r} s, expected about the documented hour"
    )
    assert "X-Amz-Signature" in query, f"SystemLogsUrl carries no signature; keys {sorted(query)!r}"

    defaults = glue.get_job(JobName=job)["Job"].get("DefaultArguments", {})
    flag = defaults.get("--enable-lakeformation-fine-grained-access")
    assert flag == "true", f"job fine-grained access argument reads {flag!r}, it was created 'true'"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
