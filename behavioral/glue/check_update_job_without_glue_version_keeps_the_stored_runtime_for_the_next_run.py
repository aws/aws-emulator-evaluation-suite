"""update-job-without-glue-version-keeps-the-stored-runtime-for-the-next-run."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-job-without-glue-version-keeps-the-stored-runtime-for-the-next-run"
GROUP = "job"
SERVICES = ["glue"]

_WAIT_BUDGET_S = 900.0

# Spark and Python versions of each Glue version, from the AWS Glue versions table.
_RUNTIME = {"5.0": ("3.5.4", "3.11")}

_SCRIPT = """\
import json
import sys

import boto3
from awsglue.utils import getResolvedOptions
from pyspark.context import SparkContext

opts = getResolvedOptions(sys.argv, ["report_bucket", "report_key"])
sc = SparkContext.getOrCreate()
report = {"spark": sc.version, "python": "%d.%d" % sys.version_info[:2]}
boto3.client("s3").put_object(
    Bucket=opts["report_bucket"], Key=opts["report_key"], Body=json.dumps(report).encode()
)
"""

_TERMINAL = ("SUCCEEDED", "FAILED", "STOPPED", "TIMEOUT", "ERROR", "EXPIRED")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_s(ctx) -> float:
    left = ctx.time_left()
    return _WAIT_BUDGET_S if left is None else max(60.0, min(_WAIT_BUDGET_S, left - 60.0))


def _empty_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _make_bucket(ctx, s3) -> str:
    bucket = ctx.unique_name("sim2real-gvkeep-")
    kwargs = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(_teardown(lambda: _empty_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return bucket


def _drop_role(iam, name: str) -> None:
    for pol in iam.list_attached_role_policies(RoleName=name)["AttachedPolicies"]:
        iam.detach_role_policy(RoleName=name, PolicyArn=pol["PolicyArn"])
    for pol in iam.list_role_policies(RoleName=name)["PolicyNames"]:
        iam.delete_role_policy(RoleName=name, PolicyName=pol)
    iam.delete_role(RoleName=name)


def _make_role(ctx, iam, bucket: str) -> str:
    name = ctx.unique_name("sim2real-gvkeep-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "glue.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _drop_role(iam, name), "NoSuchEntity"))
    iam.attach_role_policy(
        RoleName=name, PolicyArn="arn:aws:iam::aws:policy/service-role/AWSGlueServiceRole"
    )
    bucket_access = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": ["s3:GetObject", "s3:PutObject"],
                       "Resource": f"arn:aws:s3:::{bucket}/*"}],
    }
    iam.put_role_policy(RoleName=name, PolicyName="own-bucket", PolicyDocument=json.dumps(bucket_access))
    return arn


def _start(glue, job: str, bucket: str, key: str) -> str:
    """StartJobRun refuses a role Glue cannot assume yet; a just-created role needs propagation."""
    args = {"--report_bucket": bucket, "--report_key": key}
    delay = 2.0
    for attempt in range(10):
        try:
            return glue.start_job_run(JobName=job, Arguments=args)["JobRunId"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in ("InvalidInputException", "AccessDeniedException") \
                    or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 20.0)
    raise AssertionError("unreachable")


def _finish(ctx, glue, job: str, run_id: str) -> dict:
    deadline = time.monotonic() + _wait_s(ctx)
    delay = 2.0
    while True:
        run = glue.get_job_run(JobName=job, RunId=run_id)["JobRun"]
        if run["JobRunState"] in _TERMINAL:
            return run
        if time.monotonic() > deadline:
            raise AssertionError(f"job run still {run['JobRunState']!r} when the wait ran out")
        time.sleep(delay)
        delay = min(delay * 1.5, 15.0)


def _stop_if_running(glue, job: str, run_id: str) -> None:
    state = glue.get_job_run(JobName=job, RunId=run_id)["JobRun"]["JobRunState"]
    if state in _TERMINAL:
        return
    glue.batch_stop_job_run(JobName=job, JobRunIds=[run_id])
    deadline = time.monotonic() + 120.0
    while glue.get_job_run(JobName=job, RunId=run_id)["JobRun"]["JobRunState"] not in _TERMINAL:
        if time.monotonic() > deadline:
            raise AssertionError("a stopped job run did not reach a terminal state")
        time.sleep(2.0)


def _report(s3, bucket: str, key: str) -> dict:
    return json.loads(s3.get_object(Bucket=bucket, Key=key)["Body"].read())


def _run_once(ctx, glue, s3, job: str, bucket: str, key: str) -> tuple[dict, dict]:
    run_id = _start(glue, job, bucket, key)
    ctx.on_cleanup(_teardown(lambda r=run_id: _stop_if_running(glue, job, r), "EntityNotFoundException"))
    run = _finish(ctx, glue, job, run_id)
    assert run["JobRunState"] == "SUCCEEDED", (
        f"job run ended {run['JobRunState']!r}: {run.get('ErrorMessage')!r}"
    )
    return run, _report(s3, bucket, key)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data",
      "depends:aws-managed-policy:AWSGlueServiceRole")
def run(ctx) -> None:
    """An UpdateJob that leaves GlueVersion out keeps the job on its stored version, so the next run
    executes on that version's Spark and Python rather than on the default for a new job.

    Reference: https://docs.aws.amazon.com/glue/latest/dg/release-notes.html
    """
    glue = ctx.client("glue")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")

    bucket = _make_bucket(ctx, s3)
    s3.put_object(Bucket=bucket, Key="script/report_runtime.py", Body=_SCRIPT.encode())
    role = _make_role(ctx, iam, bucket)

    job = ctx.unique_name("sim2real-gvkeep-job-")
    definition = {
        "Role": role,
        "Command": {"Name": "glueetl", "PythonVersion": "3",
                    "ScriptLocation": f"s3://{bucket}/script/report_runtime.py"},
        "WorkerType": "G.1X",
        "NumberOfWorkers": 2,
        "MaxRetries": 0,
    }
    glue.create_job(Name=job, GlueVersion="5.0", Timeout=10, Tags={"sim2real": CHECK}, **definition)
    ctx.on_cleanup(_teardown(lambda: glue.delete_job(JobName=job), "EntityNotFoundException"))

    glue.update_job(JobName=job, JobUpdate={"Timeout": 9, "Description": "timeout lowered", **definition})
    stored = glue.get_job(JobName=job)["Job"]
    assert (stored.get("GlueVersion"), stored.get("Timeout")) == ("5.0", 9), (
        f"GetJob after the update reads GlueVersion/Timeout {(stored.get('GlueVersion'), stored.get('Timeout'))!r}"
    )

    # fixed-wait: IAM exposes no signal that Glue can assume a new role, and StartJobRun can
    # accept a run whose executor still cannot, so the role gets time to propagate first.
    time.sleep(20)

    ran, seen = _run_once(ctx, glue, s3, job, bucket, "report/run.json")
    assert (ran.get("GlueVersion"), ran.get("Timeout")) == ("5.0", 9), (
        f"the run after the update reads GlueVersion/Timeout {(ran.get('GlueVersion'), ran.get('Timeout'))!r}"
    )
    want = {"spark": _RUNTIME["5.0"][0], "python": _RUNTIME["5.0"][1]}
    got = {"spark": seen["spark"].split("-")[0], "python": seen["python"]}
    assert got == want, f"the run after the update reported runtime {seen!r}, expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
