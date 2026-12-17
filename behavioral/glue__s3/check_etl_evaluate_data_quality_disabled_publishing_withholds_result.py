"""etl-evaluate-data-quality-disabled-publishing-withholds-result."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "etl-evaluate-data-quality-disabled-publishing-withholds-result"
GROUP = "data-quality"
SERVICES = ["glue", "s3"]

_ON = "publishing-left-default"
_OFF = "publishing-turned-off"
_ROWS = 7
#: A Glue 4.0 run on two G.1X workers starts, evaluates and ends within a few minutes.
_JOB_DEADLINE_S = 900.0
#: Published results become listable shortly after the run ends.
_LISTING_WAIT_S = 120.0
#: Written by the script once the publishing-off evaluation has returned its outcomes.
_MARKER = "marker/withheld.json"
_TERMINAL = ("SUCCEEDED", "FAILED", "STOPPED", "TIMEOUT", "ERROR")

_SCRIPT = f"""
import json
import sys

import boto3
from awsglue.context import GlueContext
from awsglue.utils import getResolvedOptions
from awsgluedq.transforms import EvaluateDataQuality
from pyspark.context import SparkContext

args = getResolvedOptions(sys.argv, ["JOB_NAME", "source", "bucket"])
glue_context = GlueContext(SparkContext.getOrCreate())
frame = glue_context.create_dynamic_frame.from_options(
    connection_type="s3", connection_options={{"paths": [args["source"]]}}, format="csv")
rules = "Rules = [ RowCount = {_ROWS} ]"
withheld = EvaluateDataQuality.apply(
    frame=frame, ruleset=rules,
    publishing_options={{"dataQualityEvaluationContext": "{_OFF}",
                         "enableDataQualityResultsPublishing": False}})
outcomes = [row["Outcome"] for row in withheld.toDF().collect()]
boto3.client("s3").put_object(Bucket=args["bucket"], Key="{_MARKER}",
                              Body=json.dumps(outcomes).encode())
published = EvaluateDataQuality.apply(
    frame=frame, ruleset=rules,
    publishing_options={{"dataQualityEvaluationContext": "{_ON}"}})
published.toDF().count()
"""


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _within(ctx, wanted_s: float) -> float:
    """``wanted_s``, cut so 30 s of the runner's time remain when it lapses."""
    remaining = ctx.time_left()
    return wanted_s if remaining is None else max(10.0, min(wanted_s, remaining - 30.0))


def _clear_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _finish_runs(glue, job: str) -> None:
    """Stop any run of ``job`` still going and wait until every run is terminal."""
    deadline = time.monotonic() + 50.0
    while True:
        runs = glue.get_job_runs(JobName=job)["JobRuns"]
        live = [r["Id"] for r in runs if r["JobRunState"] not in _TERMINAL]
        if not live:
            return
        glue.batch_stop_job_run(JobName=job, JobRunIds=live)
        if time.monotonic() > deadline:
            raise AssertionError(f"{len(live)} run(s) of the job still not terminal at cleanup")
        time.sleep(2)


def _results_of_run(glue, job: str, run_id: str) -> list[dict]:
    """Every listed result of ``job`` that names ``run_id``, across all pages."""
    found, token = [], None
    while True:
        page = glue.list_data_quality_results(
            Filter={"JobName": job}, **({"NextToken": token} if token else {}))
        found.extend(page["Results"])
        token = page.get("NextToken")
        if not token:
            return [r for r in found if r.get("JobRunId") == run_id]


def _run_job(ctx, glue, job: str) -> tuple[str, dict]:
    """Start one run of ``job`` and return its id and its terminal state."""
    run_id = glue.start_job_run(JobName=job)["JobRunId"]
    assert re.fullmatch(r"jr_[0-9a-f]+", run_id), (
        f"the job run id is not jr_ and hex digits ({len(run_id)} chars)"
    )
    deadline = time.monotonic() + _within(ctx, _JOB_DEADLINE_S)
    pause = 2.0
    while True:
        state = glue.get_job_run(JobName=job, RunId=run_id)["JobRun"]
        if state["JobRunState"] in _TERMINAL:
            return run_id, state
        if time.monotonic() > deadline:
            raise AssertionError(f"job run still {state['JobRunState']!r} at its deadline")
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)


@tags("axis:negative-delivery", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "depends:aws-managed-policy:AWSGlueServiceRole", "dp:api", "plane:data")
def run(ctx) -> None:
    """In one ETL job run, EvaluateDataQuality evaluates but publishes no result for a call that sets
    enableDataQualityResultsPublishing false, and publishes one for a later call that leaves it unset.

    Reference: https://docs.aws.amazon.com/glue/latest/dg/glue-data-quality-api.html
    """
    glue = ctx.client("glue")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")

    bucket = ctx.unique_name("sim2real-xsvc-dqpub-").lower()
    job = ctx.unique_name("sim2real-xsvc-dqpub-job-")
    role = ctx.unique_name("sim2real-xsvc-dqpub-role-")

    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "glue.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:aws[a-z-]*:iam::{ctx.account}:role/{re.escape(role)}", role_arn), (
        "CreateRole returned an ARN that does not name the new role in this account"
    )
    partition = role_arn.split(":")[1]
    managed = f"arn:{partition}:iam::aws:policy/service-role/AWSGlueServiceRole"
    iam.attach_role_policy(RoleName=role, PolicyArn=managed)
    ctx.on_cleanup(_teardown(lambda: iam.detach_role_policy(RoleName=role, PolicyArn=managed),
                             "NoSuchEntity"))

    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    placement = ({} if ctx.region == "us-east-1"
                 else {"CreateBucketConfiguration": {"LocationConstraint": ctx.region}})
    s3.create_bucket(Bucket=bucket, **placement)
    ctx.on_cleanup(_teardown(lambda: _clear_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_object(Bucket=bucket, Key="code/evaluate.py", Body=_SCRIPT.encode())
    s3.put_object(Bucket=bucket, Key="input/rows.csv",
                  Body="".join(f"{n},item-{n}\n" for n in range(_ROWS)).encode())

    access = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": ["s3:GetObject", "s3:ListBucket"],
         "Resource": [f"arn:{partition}:s3:::{bucket}", f"arn:{partition}:s3:::{bucket}/*"]},
        {"Effect": "Allow", "Action": "s3:PutObject",
         "Resource": f"arn:{partition}:s3:::{bucket}/{_MARKER}"}]}
    iam.put_role_policy(RoleName=role, PolicyName="job-bucket", PolicyDocument=json.dumps(access))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="job-bucket"),
                             "NoSuchEntity"))

    glue.create_job(
        Name=job, Role=role_arn, GlueVersion="4.0", WorkerType="G.1X", NumberOfWorkers=2,
        Timeout=10, MaxRetries=0,
        Command={"Name": "glueetl", "PythonVersion": "3",
                 "ScriptLocation": f"s3://{bucket}/code/evaluate.py"},
        DefaultArguments={"--source": f"s3://{bucket}/input/", "--bucket": bucket},
        Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: glue.delete_job(JobName=job), "EntityNotFoundException"))
    ctx.on_cleanup(lambda: _finish_runs(glue, job))

    # fixed-wait: IAM exposes no signal that Glue can assume a role created moments ago.
    time.sleep(10)
    for attempt in range(3):
        run_id, state = _run_job(ctx, glue, job)
        if not (state["JobRunState"] == "FAILED"
                and f"exception Role {role_arn}" in state.get("ErrorMessage", "")) or attempt == 2:
            break
        time.sleep(2)
    assert state["JobRunState"] == "SUCCEEDED", (
        f"job run ended {state['JobRunState']!r}: {state.get('ErrorMessage', '')[-240:]!r}"
    )

    marker = json.loads(s3.get_object(Bucket=bucket, Key=_MARKER)["Body"].read())
    assert marker == ["Passed"], (
        f"the publishing-off evaluation of RowCount = {_ROWS} returned outcomes {marker!r}"
    )

    wait_end = time.monotonic() + _within(ctx, _LISTING_WAIT_S)
    while True:
        listed = _results_of_run(glue, job, run_id)
        if listed or time.monotonic() > wait_end:
            break
        time.sleep(2)
    assert len(listed) == 1, f"the job run published {len(listed)} results, expected 1: {listed!r}"
    assert re.fullmatch(r"dqresult-[0-9a-f]+", listed[0]["ResultId"]), (
        f"the listed result id is not dqresult- and hex digits ({len(listed[0]['ResultId'])} chars)"
    )

    result = glue.get_data_quality_result(ResultId=listed[0]["ResultId"])
    assert result["EvaluationContext"] == _ON, (
        f"the one published result carries context {result.get('EvaluationContext')!r}, expected {_ON!r}"
    )
    assert (result["JobName"], result["JobRunId"]) == (job, run_id), (
        "the published result names another job or run"
    )
    outcomes = [(r["Result"], r.get("EvaluatedMetrics", {}).get("Dataset.*.RowCount"))
                for r in result["RuleResults"]]
    assert outcomes == [("PASS", float(_ROWS))], (
        f"RowCount = {_ROWS} over the {_ROWS}-row input reported {outcomes!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
