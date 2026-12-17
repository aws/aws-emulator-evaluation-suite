"""dq-results-withheld-without-runtime-configuration-access."""
from __future__ import annotations

import gzip
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "dq-results-withheld-without-runtime-configuration-access"
GROUP = "data-quality"
SERVICES = ["emr-serverless", "glue"]

RELEASE = "emr-spark-8.1.0"
_TERMINAL = ("SUCCESS", "FAILED", "CANCELLED")
# EMR Serverless ApplicationId and JobRunId: lowercase alphanumerics, 1 to 64 characters.
_EMRS_ID = re.compile(r"^[0-9a-z]{1,64}$")
# A Glue Data Quality result id: "dqresult-" and 40 lowercase hex digits.
_DQ_RESULT_ID = re.compile(r"^dqresult-[0-9a-f]{40}$")

# Spark start-up plus two concurrent job runs, then the application stop and delete.
_APP_READY_BUDGET_S = 300.0
_JOB_BUDGET_S = 900.0
_PUBLISH_BUDGET_S = 180.0
_APP_DELETE_BUDGET_S = 300.0
# EMR Serverless ends a run at this bound itself, so no run outlives the check.
_RUN_TIMEOUT_MIN = 8

_SPARK_SIZING = (
    "--conf spark.driver.cores=1 --conf spark.driver.memory=2g "
    "--conf spark.executor.cores=1 --conf spark.executor.memory=2g "
    "--conf spark.executor.instances=1 --conf spark.dynamicAllocation.enabled=false"
)

# Three rows, one null in "note": the first rule passes and the second fails on every target.
_DQ_SCRIPT = '''\
import sys

from pyspark.sql import Row, SparkSession
from awsdataquality.transforms import EvaluateDataQuality

out_uri, context = sys.argv[1:3]
spark = SparkSession.builder.appName("sim2real-dq-publish").getOrCreate()
frame = spark.createDataFrame([
    Row(item_id=1, note="first"),
    Row(item_id=2, note=None),
    Row(item_id=3, note="third"),
])
ruleset = """Rules = [
    RowCount = 3,
    IsComplete "note"
]"""
outcome = EvaluateDataQuality.apply(
    frame=frame,
    ruleset=ruleset,
    publishing_options={
        "dataQualityEvaluationContext": context,
        "enableDataQualityResultsPublishing": True,
    },
)
print("dq: evaluated", flush=True)
outcome.selectExpr("Rule as rule", "Outcome as outcome").coalesce(1).write.json(out_uri)
print("dq: outcome written", flush=True)
spark.stop()
'''


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _budget_s(ctx, cap_s: float) -> float:
    """A wait's bound: ``cap_s``, held 10 s inside the time the runner has left."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 10.0))


def _bucket(ctx, s3) -> str:
    name = ctx.unique_name("sim2real-xsvc-dq-")
    kwargs = {"Bucket": name}
    # us-east-1 is S3's default location and refuses a LocationConstraint naming it.
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)

    def empty_and_delete() -> None:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=name):
            keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
            if keys:
                s3.delete_objects(Bucket=name, Delete={"Objects": keys})
        s3.delete_bucket(Bucket=name)

    ctx.on_cleanup(_teardown(empty_and_delete, "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_public_access_block(
        Bucket=name,
        PublicAccessBlockConfiguration={
            "BlockPublicAcls": True, "IgnorePublicAcls": True,
            "BlockPublicPolicy": True, "RestrictPublicBuckets": True,
        },
    )
    return name


def _job_role(ctx, iam, bucket: str, label: str, glue_actions: list[str]) -> str:
    """A job runtime role scoped to the check's bucket plus exactly ``glue_actions``."""
    name = ctx.unique_name(f"sim2real-xsvc-dq-{label}-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "emr-serverless.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": ["s3:GetObject", "s3:PutObject", "s3:DeleteObject", "s3:ListBucket",
                           "s3:AbortMultipartUpload"],
                "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"],
            },
            {"Effect": "Allow", "Action": glue_actions, "Resource": "*"},
        ],
    }
    iam.put_role_policy(RoleName=name, PolicyName="dq-job", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="dq-job"), "NoSuchEntity"
    ))
    return arn


def _delete_application(emrs, app_id: str, budget_s: float) -> None:
    """Stop the application if it runs, then delete it and wait until it reads TERMINATED."""
    deadline = time.monotonic() + budget_s
    try:
        state = emrs.get_application(applicationId=app_id)["application"]["state"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    if state == "TERMINATED":
        return
    if state in ("STARTING", "STARTED"):
        emrs.stop_application(applicationId=app_id)
    while state not in ("CREATED", "STOPPED"):
        if time.monotonic() > deadline:
            raise AssertionError(f"application stuck in {state!r} before its delete")
        time.sleep(2)
        state = emrs.get_application(applicationId=app_id)["application"]["state"]
    emrs.delete_application(applicationId=app_id)
    while emrs.get_application(applicationId=app_id)["application"]["state"] != "TERMINATED":
        if time.monotonic() > deadline:
            raise AssertionError("application never reached TERMINATED after its delete")
        time.sleep(2)


def _start(ctx, emrs, app_id: str, role_arn: str, bucket: str, label: str, context: str) -> str:
    driver = {
        "sparkSubmit": {
            "entryPoint": f"s3://{bucket}/script/dq.py",
            "entryPointArguments": [f"s3://{bucket}/outcome/{label}/", context],
            "sparkSubmitParameters": _SPARK_SIZING,
        }
    }
    # A new role can be refused by StartJobRun until IAM has propagated it.
    for attempt in range(8):
        try:
            run_id = emrs.start_job_run(
                applicationId=app_id,
                executionRoleArn=role_arn,
                jobDriver=driver,
                name=f"dq-{label}",
                executionTimeoutMinutes=_RUN_TIMEOUT_MIN,
                configurationOverrides={"monitoringConfiguration": {
                    "s3MonitoringConfiguration": {"logUri": f"s3://{bucket}/logs/"},
                }},
                tags={"sim2real": CHECK},
            )["jobRunId"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 20))
            continue
        assert _EMRS_ID.match(run_id), (
            f"StartJobRun returned a jobRunId of {len(run_id)} characters outside [0-9a-z]{{1,64}}"
        )
        return run_id
    raise AssertionError("unreachable")


def _driver_tail(s3, bucket: str, app_id: str, run_id: str) -> str:
    """The driver's stdout and the tail of its stderr, for a failure message."""
    parts = []
    for stream, size in (("stdout", 400), ("stderr", 1200)):
        key = f"logs/applications/{app_id}/jobs/{run_id}/SPARK_DRIVER/{stream}.gz"
        try:
            body = s3.get_object(Bucket=bucket, Key=key)["Body"].read()
        except ClientError as exc:
            parts.append(f"{stream}: (absent, {exc.response['Error']['Code']})")
            continue
        parts.append(f"{stream}: {gzip.decompress(body).decode('utf-8', 'replace')[-size:]}")
    return " | ".join(parts)


def _cancel_and_wait(emrs, app_id: str, run_id: str, budget_s: float) -> None:
    """Cancel a job run unless it has ended, and wait until it reads a terminal state."""
    deadline = time.monotonic() + budget_s
    state = emrs.get_job_run(applicationId=app_id, jobRunId=run_id)["jobRun"]["state"]
    if state not in _TERMINAL:
        emrs.cancel_job_run(applicationId=app_id, jobRunId=run_id)
    while state not in _TERMINAL:
        if time.monotonic() > deadline:
            raise AssertionError(f"job run still {state!r} after its cancel")
        time.sleep(2)
        state = emrs.get_job_run(applicationId=app_id, jobRunId=run_id)["jobRun"]["state"]


def _outcome_rows(s3, bucket: str, prefix: str) -> list[dict]:
    """The JSON-lines rows Spark wrote under ``prefix``."""
    rows: list[dict] = []
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=prefix):
        for obj in page.get("Contents", []):
            if obj["Key"].rsplit("/", 1)[-1].startswith("part-"):
                body = s3.get_object(Bucket=bucket, Key=obj["Key"])["Body"].read().decode()
                rows += [json.loads(line) for line in body.splitlines() if line.strip()]
    return rows


def _results_for(glue, context: str) -> list[str]:
    ids: list[str] = []
    token = None
    while True:
        kwargs = {"Filter": {"EvaluationContext": context}}
        if token:
            kwargs["NextToken"] = token
        page = glue.list_data_quality_results_v2(**kwargs)
        ids += [r["ResultId"] for r in page["Results"] if r.get("EvaluationContext") == context]
        token = page.get("NextToken")
        if not token:
            return ids


@tags("axis:negative-delivery", "cap:c3", "cap:c7", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """Spark Data Quality evaluates in-process either way, but only a job role holding
    glue:AccessDataQualityRuntimeConfiguration publishes its result to Glue Data Quality.

    Reference: https://docs.aws.amazon.com/emr/latest/EMR-Serverless-UserGuide/emr-serverless-data-quality.html
    Reference: https://docs.aws.amazon.com/emr/latest/ManagementGuide/emr-dq-troubleshooting.html
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    emrs = ctx.client("emr-serverless")
    glue = ctx.client("glue")

    bucket = _bucket(ctx, s3)
    granted = _job_role(ctx, iam, bucket, "granted",
                        ["glue:PublishDataQuality", "glue:AccessDataQualityRuntimeConfiguration"])
    withheld = _job_role(ctx, iam, bucket, "withheld", ["glue:PublishDataQuality"])
    s3.put_object(Bucket=bucket, Key="script/dq.py", Body=_DQ_SCRIPT.encode())

    app_id = emrs.create_application(
        name=ctx.unique_name("sim2real-xsvc-dq-"),
        releaseLabel=RELEASE,
        type="SPARK",
        maximumCapacity={"cpu": "8 vCPU", "memory": "32 GB"},
        autoStopConfiguration={"enabled": True, "idleTimeoutMinutes": 1},
        tags={"sim2real": CHECK},
    )["applicationId"]
    ctx.on_cleanup(lambda: _delete_application(emrs, app_id, _APP_DELETE_BUDGET_S))
    assert _EMRS_ID.match(app_id), (
        f"CreateApplication returned an applicationId of {len(app_id)} characters outside "
        "[0-9a-z]{1,64}"
    )

    deadline = time.monotonic() + _budget_s(ctx, _APP_READY_BUDGET_S)
    state = emrs.get_application(applicationId=app_id)["application"]["state"]
    while state != "CREATED":
        assert state == "CREATING", f"application went to {state!r} instead of CREATED"
        assert time.monotonic() < deadline, f"application still {state!r} at its deadline"
        time.sleep(2)
        state = emrs.get_application(applicationId=app_id)["application"]["state"]

    contexts = {
        "granted": ctx.unique_name("sim2real-dq-granted-"),
        "withheld": ctx.unique_name("sim2real-dq-withheld-"),
    }
    roles = {"granted": granted, "withheld": withheld}
    runs: dict[str, str] = {}
    for label in ("granted", "withheld"):
        run_id = _start(ctx, emrs, app_id, roles[label], bucket, label, contexts[label])
        ctx.on_cleanup(lambda rid=run_id: _cancel_and_wait(emrs, app_id, rid, 120.0))
        runs[label] = run_id

    started = time.monotonic()
    deadline = started + _budget_s(ctx, _JOB_BUDGET_S)
    final: dict[str, dict] = {}
    # A Spark run takes minutes: back off from 2 s so the poll stays a handful of reads.
    pause = 2.0
    while len(final) < len(runs):
        for label, run_id in runs.items():
            if label in final:
                continue
            job = emrs.get_job_run(applicationId=app_id, jobRunId=run_id)["jobRun"]
            if job["state"] in _TERMINAL:
                final[label] = job
        if len(final) < len(runs):
            assert time.monotonic() < deadline, (
                f"job runs {sorted(set(runs) - set(final))!r} not terminal after "
                f"{time.monotonic() - started:.0f} s"
            )
            time.sleep(pause)
            pause = min(pause * 1.5, 20.0)

    for label, job in final.items():
        assert job["state"] == "SUCCESS", (
            f"the {label} job run ended {job['state']!r} ({job.get('stateDetails')!r}): "
            f"{_driver_tail(s3, bucket, app_id, runs[label])!r}"
        )

    expected = [
        {"rule": "RowCount = 3", "outcome": "Passed"},
        {"rule": 'IsComplete "note"', "outcome": "Failed"},
    ]
    for label in runs:
        rows = _outcome_rows(s3, bucket, f"outcome/{label}/")
        assert sorted(rows, key=lambda r: r["rule"]) == sorted(expected, key=lambda r: r["rule"]), (
            f"the {label} run evaluated the ruleset in-process to {rows!r}, expected {expected!r}"
        )

    start = time.monotonic()
    deadline = start + _budget_s(ctx, _PUBLISH_BUDGET_S)
    published = _results_for(glue, contexts["granted"])
    while not published:
        assert time.monotonic() < deadline, (
            "the run whose role holds glue:AccessDataQualityRuntimeConfiguration published no "
            "result under its evaluation context"
        )
        time.sleep(2)
        published = _results_for(glue, contexts["granted"])
    latency = time.monotonic() - start
    assert len(published) == 1, f"one run published {len(published)} results under its context"
    assert _DQ_RESULT_ID.match(published[0]), (
        f"the listed ResultId ({len(published[0])} characters) is not dqresult- and 40 hex digits"
    )

    result = glue.get_data_quality_result_v2(ResultId=published[0])
    assert result["EvaluationContext"] == contexts["granted"], (
        f"the published result carries context {result.get('EvaluationContext')!r}"
    )
    verdicts = sorted(r["Result"] for r in result["RuleResults"])
    assert verdicts == ["FAIL", "PASS"], f"published rule results were {verdicts!r}"
    assert result["Score"] == 0.5, f"published score was {result['Score']!r}, expected 0.5"
    dims = result.get("Dimensions") or {}
    assert dims.get("Platform") == "emr-serverless", (
        f"the published result's Platform dimension is {dims.get('Platform')!r}"
    )
    assert (dims.get("ClusterId"), dims.get("RunId")) == (app_id, runs["granted"]), (
        "the published result's ClusterId and RunId dimensions do not name the application "
        f"and job run that produced it (dimension keys {sorted(dims)!r})"
    )

    # Both runs had already ended, so a publish from the withheld run would be listed by now.
    window = max(10.0, 3 * latency)
    stop_at = time.monotonic() + window
    leaked = _results_for(glue, contexts["withheld"])
    while not leaked and time.monotonic() < stop_at:
        time.sleep(2)
        leaked = _results_for(glue, contexts["withheld"])
    assert leaked == [], (
        f"a role without glue:AccessDataQualityRuntimeConfiguration published {len(leaked)} "
        "result(s) under its evaluation context"
    )

    _delete_application(emrs, app_id, _budget_s(ctx, _APP_DELETE_BUDGET_S))


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
