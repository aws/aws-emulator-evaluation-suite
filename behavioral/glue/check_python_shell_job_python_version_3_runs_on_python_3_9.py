"""python-shell-job-python-version-3-runs-on-python-3-9."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "python-shell-job-python-version-3-runs-on-python-3-9"
GROUP = "job-run"
SERVICES = ["glue"]

_SCRIPT = b"""import sys
import boto3

args = dict(zip(sys.argv[1::2], sys.argv[2::2]))
bucket = args["--report_bucket"]
key = args["--report_key"]
seen = "%d.%d" % (sys.version_info[0], sys.version_info[1])
boto3.client("s3").put_object(Bucket=bucket, Key=key, Body=seen.encode())
"""
_SHELL_LOGS = ("/aws-glue/python-jobs/output", "/aws-glue/python-jobs/error")
_FINISHED = {"SUCCEEDED", "FAILED", "STOPPED", "TIMEOUT", "ERROR", "EXPIRED"}


def _gone_ok(undo, *codes: str):
    """A cleanup that returns only when the delete answers one of the resource's not-found codes."""

    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in codes:
                return
            raise

    return go


def _until(read, ok, what: str, budget_s: float, pause_s: float = 2.0):
    """Read until ``ok`` holds for the value; raise naming ``what`` once ``budget_s`` is spent."""
    stop = time.monotonic() + budget_s
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() > stop:
            raise AssertionError(f"{what}: not reached within {budget_s:.0f}s, last {value!r}")
        time.sleep(pause_s)


def _role(ctx, iam, bucket: str) -> str:
    """A Glue-trusted role that reads the script, writes the report key and the shell job logs."""
    name = ctx.unique_name("sim2real-pyver-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "sts:AssumeRole",
        "Principal": {"Service": "glue.amazonaws.com"}}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_gone_ok(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    group_arn = f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:/aws-glue/python-jobs/*"
    policy = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "s3:GetObject",
         "Resource": f"arn:aws:s3:::{bucket}/code/*"},
        {"Effect": "Allow", "Action": "s3:PutObject",
         "Resource": f"arn:aws:s3:::{bucket}/report/*"},
        {"Effect": "Allow",
         "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"],
         "Resource": [group_arn, f"{group_arn}:*"]},
    ]}
    iam.put_role_policy(RoleName=name, PolicyName="pyver-run", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_gone_ok(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="pyver-run"), "NoSuchEntity"))
    return arn


def _finish(glue, logs, job: str, run_id: str) -> None:
    """Wait for the run to end, stopping it if needed, then remove its log streams."""
    state = glue.get_job_run(JobName=job, RunId=run_id)["JobRun"]["JobRunState"]
    if state not in _FINISHED and state != "STOPPING":
        glue.batch_stop_job_run(JobName=job, JobRunIds=[run_id])
    _until(lambda: glue.get_job_run(JobName=job, RunId=run_id)["JobRun"]["JobRunState"],
           lambda s: s in _FINISHED, "job run end during cleanup", 300)
    for group in _SHELL_LOGS:
        _gone_ok(lambda g=group: logs.delete_log_stream(logGroupName=g, logStreamName=run_id),
                 "ResourceNotFoundException")()


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A Python shell job created with PythonVersion "3" runs its script under Python 3.9,
    as the interpreter version the script itself writes to S3 shows.

    Reference: https://docs.aws.amazon.com/glue/latest/dg/add-job-python.html
    """
    glue = ctx.client("glue")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    logs = ctx.client("logs")

    bucket = ctx.unique_name("sim2real-pyver-")
    s3.create_bucket(Bucket=bucket,
                     CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_gone_ok(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_object(Bucket=bucket, Key="code/report_version.py", Body=_SCRIPT)
    ctx.on_cleanup(_gone_ok(
        lambda: s3.delete_object(Bucket=bucket, Key="code/report_version.py"), "NoSuchBucket"))
    report_key = "report/interpreter.txt"
    ctx.on_cleanup(_gone_ok(
        lambda: s3.delete_object(Bucket=bucket, Key=report_key), "NoSuchBucket"))

    role_arn = _role(ctx, iam, bucket)

    job = ctx.unique_name("sim2real-pyver-")
    create = dict(
        Name=job,
        Role=role_arn,
        Command={"Name": "pythonshell", "PythonVersion": "3",
                 "ScriptLocation": f"s3://{bucket}/code/report_version.py"},
        DefaultArguments={"--report_bucket": bucket, "--report_key": report_key},
        MaxCapacity=0.0625,
        MaxRetries=0,
        Timeout=10,
        Tags={"sim2real": CHECK},
    )
    glue.create_job(**create)
    ctx.on_cleanup(_gone_ok(lambda: glue.delete_job(JobName=job), "EntityNotFoundException"))

    command = glue.get_job(JobName=job)["Job"]["Command"]
    assert (command.get("Name"), command.get("PythonVersion")) == ("pythonshell", "3.9"), (
        f"GetJob reads the command created with PythonVersion '3' as {command!r}"
    )

    # fixed-wait: IAM exposes no signal that Glue can assume a newly created role yet
    time.sleep(10)
    final = None
    for _ in range(3):
        run_id = glue.start_job_run(JobName=job)["JobRunId"]
        ctx.on_cleanup(lambda rid=run_id: _finish(glue, logs, job, rid))
        # Bounded by the job's own 10-minute Timeout plus start-up; reads stay under the budget.
        final = _until(
            lambda rid=run_id: glue.get_job_run(JobName=job, RunId=rid)["JobRun"],
            lambda r: r["JobRunState"] in _FINISHED, "the job run finishing",
            min(720.0, ctx.time_left() - 120),
            pause_s=8.0,  # poll-interval: a python shell run takes minutes; 8 s bounds the reads
        )
        unassumable = "should be given assume role permissions" in final.get("ErrorMessage", "")
        if final["JobRunState"] != "FAILED" or not unassumable:
            break
        # fixed-wait: the run found the role unassumable; let IAM propagate before restarting
        # poll-interval: the next read is a new run, which only helps once the role has propagated
        time.sleep(15)
    assert final["JobRunState"] == "SUCCEEDED", (
        f"the job run ended {final['JobRunState']!r}: {final.get('ErrorMessage')!r}"
    )

    body = s3.get_object(Bucket=bucket, Key=report_key)["Body"].read().decode()
    assert body == "3.9", f"the job script reported interpreter version {body!r}, expected '3.9'"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
