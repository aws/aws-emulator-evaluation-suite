"""pinning-glue-version-stops-auto-upgrade-analysis."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "pinning-glue-version-stops-auto-upgrade-analysis"
GROUP = "state-machine"
SERVICES = ["glue", "iam", "logs", "s3"]

_SCRIPT = (
    b"from pyspark.context import SparkContext\n"
    b"sc = SparkContext.getOrCreate()\n"
    b"print('evens', sc.parallelize(range(10)).filter(lambda n: n % 2 == 0).count())\n"
)
_TERMINAL = ("SUCCEEDED", "FAILED", "STOPPED", "TIMEOUT", "ERROR", "EXPIRED")
_LOG_GROUPS = ("/aws-glue/jobs/output", "/aws-glue/jobs/error", "/aws-glue/jobs/logs-v2")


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


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the consent to be refused, but it returned {result!r}")


def _poll(read, done, what: str, budget_s: float):
    """Call ``read()`` until ``done(value)``; raise naming ``what`` and the last value on timeout."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _stop_and_drain(glue, job: str, run_id: str) -> None:
    """Stop the run if it is still active and wait until it is terminal."""
    if glue.get_job_run(JobName=job, RunId=run_id)["JobRun"]["JobRunState"] not in _TERMINAL:
        glue.batch_stop_job_run(JobName=job, JobRunIds=[run_id])
    _poll(lambda: glue.get_job_run(JobName=job, RunId=run_id)["JobRun"]["JobRunState"],
          lambda s: s in _TERMINAL, "a terminal run state", 300)


def _delete_run_streams(logs, run_id: str) -> None:
    """Delete the log streams the run wrote under the shared Glue job log groups."""
    for group in _LOG_GROUPS:
        try:
            streams = logs.describe_log_streams(logGroupName=group, logStreamNamePrefix=run_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                continue
            raise
        for stream in streams["logStreams"]:
            _teardown(
                lambda s=stream["logStreamName"], g=group: logs.delete_log_stream(
                    logGroupName=g, logStreamName=s
                ),
                "ResourceNotFoundException",
            )()


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data", "plane:control")
def run(ctx) -> None:
    """A run of a job on GlueVersion auto opens an upgrade analysis; setting GlueVersion back to
    4.0 with UpdateJob stops that analysis, which then refuses an upgrade consent.

    Reference: https://docs.aws.amazon.com/glue/latest/dg/auto-version-upgrades-managing-auto-upgrade.html
    """
    glue = ctx.client("glue")
    iam = ctx.client("iam")
    s3 = ctx.client("s3")
    logs = ctx.client("logs")
    name = ctx.unique_name("sim2real-glue-upg-")

    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=name)
    else:
        s3.create_bucket(Bucket=name, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=name), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_object(Bucket=name, Key="jobs/evens.py", Body=_SCRIPT)
    ctx.on_cleanup(
        _teardown(lambda: s3.delete_object(Bucket=name, Key="jobs/evens.py"), "NoSuchBucket")
    )

    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "glue.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    role_arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    access = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "s3:GetObject", "Resource": f"arn:aws:s3:::{name}/jobs/*"},
            {"Effect": "Allow",
             "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"],
             "Resource": f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:/aws-glue/*"},
        ],
    }
    iam.put_role_policy(RoleName=name, PolicyName="script-and-logs", PolicyDocument=json.dumps(access))
    ctx.on_cleanup(
        _teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="script-and-logs"),
                  "NoSuchEntity")
    )
    # fixed-wait: IAM exposes no condition that says the new role is assumable by Glue yet
    time.sleep(10)

    spec = {
        "Role": role_arn,
        "Command": {"Name": "glueetl", "ScriptLocation": f"s3://{name}/jobs/evens.py",
                    "PythonVersion": "3"},
        "WorkerType": "G.1X", "NumberOfWorkers": 2, "Timeout": 10, "MaxRetries": 1,
    }
    glue.create_job(Name=name, GlueVersion="4.0", Tags={"sim2real": CHECK}, **spec)
    ctx.on_cleanup(_teardown(lambda: glue.delete_job(JobName=name), "EntityNotFoundException"))
    glue.update_job(JobName=name, JobUpdate={**spec, "GlueVersion": "auto"})

    run_id = glue.start_job_run(JobName=name)["JobRunId"]
    ctx.on_cleanup(lambda: _delete_run_streams(logs, run_id))
    ctx.on_cleanup(lambda: _stop_and_drain(glue, name, run_id))
    state = _poll(lambda: glue.get_job_run(JobName=name, RunId=run_id)["JobRun"]["JobRunState"],
                  lambda s: s in _TERMINAL, "a terminal run state",
                  min(900.0, ctx.time_left() - 240))
    assert state == "SUCCEEDED", f"the run on GlueVersion auto ended {state!r}, expected SUCCEEDED"

    meta = _poll(lambda: glue.get_job(JobName=name)["Job"].get("AutoUpgradeMetadata") or {},
                 lambda m: bool(m.get("AnalysisId")), "an upgrade analysis on the job", 180)
    assert meta.get("Status") != "STOPPED", "the job reports its analysis stopped before the pin"
    analysis_id = meta["AnalysisId"]
    assert meta.get("SourceVersion") == "4.0", f"the analysis upgrades from {meta.get('SourceVersion')!r}"
    before = glue.get_job_upgrade_analysis(jobName=name, analysisId=analysis_id)
    assert before["status"] != "STOPPED", "the analysis was stopped before GlueVersion was pinned"

    glue.update_job(JobName=name, JobUpdate={**spec, "GlueVersion": "4.0"})

    status = _poll(lambda: glue.get_job_upgrade_analysis(jobName=name, analysisId=analysis_id)["status"],
                   lambda s: s == "STOPPED", "a STOPPED analysis", 180)
    assert status == "STOPPED", f"the analysis is {status!r} after GlueVersion was pinned"
    after = glue.get_job_upgrade_analysis(jobName=name, analysisId=analysis_id)
    assert after["sourceVersion"] == "4.0", f"the stopped analysis names source {after['sourceVersion']!r}"
    job = glue.get_job(JobName=name)["Job"]
    assert job["GlueVersion"] == "4.0", f"GetJob reports GlueVersion {job['GlueVersion']!r}, expected '4.0'"

    code, message = _refusal(lambda: glue.start_job_upgrade_analysis(
        jobName=name, analysisId=analysis_id, upgradeConsent="APPROVE"))
    assert code == "ValidationException", f"an APPROVE consent on the stopped analysis gave {code!r}"
    head = "Cannot record upgrade consent for analysis "
    tail = ": it is not awaiting consent (current status: STOPPED)."
    assert message.startswith(head) and message.endswith(tail), (
        f"the consent refusal reads {message!r}, expected {head!r}...{tail!r}")
    assert message[len(head):-len(tail)] == analysis_id, (
        f"the consent refusal names {message[len(head):-len(tail)]!r}, not the stopped analysis")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
