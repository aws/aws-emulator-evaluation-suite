"""job-created-on-auto-version-runs-on-a-pinned-release."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "job-created-on-auto-version-runs-on-a-pinned-release"
GROUP = "job-auto-version"
SERVICES = ["glue"]

_RELEASE = re.compile(r"^[0-9]+\.[0-9]+$")
_RUN_DONE = {"SUCCEEDED", "FAILED", "STOPPED", "TIMEOUT", "ERROR", "EXPIRED"}
_LABEL = {"sim2real": "glue-auto-version-run"}

# The job sums 1..100 on the cluster and writes the total with the Spark and Python it ran on.
_SCRIPT = b"""import json
import sys

import boto3
from awsglue.utils import getResolvedOptions
from pyspark.context import SparkContext

opts = getResolvedOptions(sys.argv, ["JOB_NAME", "result_bucket", "result_key"])
sc = SparkContext.getOrCreate()
total = sc.parallelize(range(1, 101), 4).sum()
doc = {"total": total, "spark": sc.version, "python": "%d.%d" % sys.version_info[:2]}
boto3.client("s3").put_object(Bucket=opts["result_bucket"], Key=opts["result_key"],
                              Body=json.dumps(doc).encode())
"""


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


def _until(ctx, read, done, what: str, ceiling_s: float):
    """Re-read until ``done(value)``, inside the check's remaining time; raise naming the last read."""
    left = ctx.time_left()
    budget = ceiling_s if left is None else max(15.0, min(ceiling_s, left - 60.0))
    deadline = time.monotonic() + budget
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen within {budget:.0f}s; last read {value!r}")
        time.sleep(2)


def _stop_run(glue, job: str, run_id: str) -> None:
    """Stop the run if it is still going and wait for it to settle before the job is deleted."""
    state = glue.get_job_run(JobName=job, RunId=run_id)["JobRun"]["JobRunState"]
    if state not in _RUN_DONE:
        glue.batch_stop_job_run(JobName=job, JobRunIds=[run_id])
    deadline = time.monotonic() + 240
    while state not in _RUN_DONE:
        if time.monotonic() > deadline:
            raise AssertionError(f"job run still {state!r} after the stop request")
        time.sleep(2)
        state = glue.get_job_run(JobName=job, RunId=run_id)["JobRun"]["JobRunState"]


def _reap_log_group(logs, name: str, budget_s: float = 90.0) -> None:
    """Delete log group ``name`` until three reads in a row find it gone."""
    deadline = time.monotonic() + budget_s
    clean = 0
    while clean < 3:
        found = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in found):
            clean = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            clean += 1
        if clean < 3:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group {name} kept coming back for {budget_s}s")
            time.sleep(2)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """A job created with GlueVersion auto keeps auto on the job, while its run executes on a
    concrete release that really computes and writes the job's output. GetJob reads bracket the
    run: the job reports no upgrade metadata before it, and still none after it succeeds.

    Reference: https://docs.aws.amazon.com/glue/latest/dg/auto-version-upgrades-how-an-auto-upgrade-evaluation-works.html
    """
    glue = ctx.client("glue")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    logs = ctx.client("logs")
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]

    bucket = ctx.unique_name("sim2real-behav-glue-auto-")
    s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    script_key, result_key = "code/sum.py", "result/total.json"
    s3.put_object(Bucket=bucket, Key=script_key, Body=_SCRIPT)
    ctx.on_cleanup(_teardown(lambda: s3.delete_object(Bucket=bucket, Key=script_key), "NoSuchBucket"))
    ctx.on_cleanup(_teardown(lambda: s3.delete_object(Bucket=bucket, Key=result_key), "NoSuchBucket"))

    log_group = "/" + ctx.unique_name("sim2real-behav-glue-auto-")
    logs.create_log_group(logGroupName=log_group, tags=_LABEL)
    ctx.on_cleanup(lambda: _reap_log_group(logs, log_group))

    role = ctx.unique_name("sim2real-behav-glue-auto-")
    trust = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": {"Service": "glue.amazonaws.com"}, "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": "glue-auto-version-run"}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    group_arn = f"arn:{partition}:logs:{ctx.region}:{ctx.account}:log-group:{log_group}"
    access = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "s3:GetObject", "Resource": f"arn:{partition}:s3:::{bucket}/code/*"},
        {"Effect": "Allow", "Action": "s3:PutObject", "Resource": f"arn:{partition}:s3:::{bucket}/result/*"},
        {"Effect": "Allow", "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents",
                                       "logs:DescribeLogStreams"],
         "Resource": [group_arn, f"{group_arn}:*"]},
    ]}
    iam.put_role_policy(RoleName=role, PolicyName="job-io", PolicyDocument=json.dumps(access))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="job-io"),
                             "NoSuchEntity"))
    # fixed-wait: IAM propagation; no read reports when Glue can assume a new role
    time.sleep(10)

    job = ctx.unique_name("sim2real-behav-glue-auto-")
    glue.create_job(
        Name=job, Role=role_arn, GlueVersion="auto", MaxRetries=1, Timeout=15,
        WorkerType="G.1X", NumberOfWorkers=2, Tags=_LABEL,
        Command={"Name": "glueetl", "ScriptLocation": f"s3://{bucket}/{script_key}", "PythonVersion": "3"},
        DefaultArguments={"--continuous-log-logGroup": log_group,
                          "--enable-continuous-cloudwatch-log": "true",
                          "--result_bucket": bucket, "--result_key": result_key},
    )
    ctx.on_cleanup(_teardown(lambda: glue.delete_job(JobName=job), "EntityNotFoundException"))
    created = glue.get_job(JobName=job)["Job"]
    assert created["GlueVersion"] == "auto", f"the new job reads GlueVersion {created['GlueVersion']!r}"
    assert created.get("AutoUpgradeMetadata") is None, (
        f"a new job on auto reports upgrade metadata {created['AutoUpgradeMetadata']!r} before any run"
    )

    run_id = glue.start_job_run(JobName=job)["JobRunId"]
    ctx.on_cleanup(lambda: _stop_run(glue, job, run_id))
    finished = _until(ctx, lambda: glue.get_job_run(JobName=job, RunId=run_id)["JobRun"],
                      lambda r: r["JobRunState"] in _RUN_DONE, "the job run finishing", 900.0)
    assert finished["JobRunState"] == "SUCCEEDED", (
        f"the run ended {finished['JobRunState']!r}: {finished.get('ErrorMessage')!r}"
    )
    release = finished["GlueVersion"]
    assert release != "auto" and _RELEASE.match(release), (
        f"the run reports GlueVersion {release!r}, not the concrete release it ran on"
    )

    doc = json.loads(s3.get_object(Bucket=bucket, Key=result_key)["Body"].read())
    assert doc["total"] == 5050, f"the run wrote total {doc['total']!r}, expected 5050 for 1..100"
    assert re.match(r"^[0-9]+\.[0-9]+", doc["spark"]), f"the run wrote Spark version {doc['spark']!r}"

    after = glue.get_job(JobName=job)["Job"]
    assert after["GlueVersion"] == "auto", (
        f"after a successful first run the job reads GlueVersion {after['GlueVersion']!r}, not auto"
    )
    meta = after.get("AutoUpgradeMetadata")
    assert meta is None, f"a job created on auto reports upgrade metadata {meta!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
