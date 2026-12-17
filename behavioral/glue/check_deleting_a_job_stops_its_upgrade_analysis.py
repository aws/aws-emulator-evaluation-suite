"""deleting-a-job-stops-its-upgrade-analysis."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deleting-a-job-stops-its-upgrade-analysis"
GROUP = "job-auto-version"
SERVICES = ["glue"]

_LABEL = {"sim2real": "glue-auto-version-delete"}
_ANALYSIS_ID = re.compile(r"^ja-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")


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
    """The (code, message) ``fn`` is refused with; an unexpected success raises, quoting it."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call answered {got!r}")


def _until(ctx, read, done, what: str, ceiling_s: float = 90.0):
    """Re-read until ``done(value)``, inside the check's remaining time; raise naming the last read."""
    left = ctx.time_left()
    budget = ceiling_s if left is None else max(10.0, min(ceiling_s, left - 30.0))
    deadline = time.monotonic() + budget
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen within {budget:.0f}s; last read {value!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c3", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Deleting an auto-upgrading job stops its observing analysis: the analysis stays readable by
    job name and id and ends STOPPED, and a new job under the name switched to auto observes
    under an analysis of its own.

    Reference: https://docs.aws.amazon.com/glue/latest/dg/auto-version-upgrades-monitoring-auto-upgrades.html
    """
    glue = ctx.client("glue")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]

    bucket = ctx.unique_name("sim2real-behav-glue-del-")
    s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_object(Bucket=bucket, Key="jobs/ingest.py", Body=b"print('ingest')\n")
    ctx.on_cleanup(_teardown(lambda: s3.delete_object(Bucket=bucket, Key="jobs/ingest.py"), "NoSuchBucket"))

    role = ctx.unique_name("sim2real-behav-glue-del-")
    trust = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": {"Service": "glue.amazonaws.com"}, "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": "glue-auto-version-delete"}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    read_jobs = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "s3:GetObject", "Resource": f"arn:{partition}:s3:::{bucket}/jobs/*"}]}
    iam.put_role_policy(RoleName=role, PolicyName="read-jobs", PolicyDocument=json.dumps(read_jobs))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="read-jobs"),
                             "NoSuchEntity"))
    # fixed-wait: IAM propagation; no read reports when Glue can assume a new role
    time.sleep(10)

    job = ctx.unique_name("sim2real-behav-glue-del-")
    body = {"Role": role_arn, "MaxRetries": 1, "WorkerType": "G.1X", "NumberOfWorkers": 2,
            "Command": {"Name": "glueetl", "ScriptLocation": f"s3://{bucket}/jobs/ingest.py",
                        "PythonVersion": "3"}}
    glue.create_job(Name=job, GlueVersion="4.0", Tags=_LABEL, **body)
    ctx.on_cleanup(_teardown(lambda: glue.delete_job(JobName=job), "EntityNotFoundException"))
    glue.update_job(JobName=job, JobUpdate={"GlueVersion": "auto", **body})
    meta = _until(ctx, lambda: glue.get_job(JobName=job)["Job"].get("AutoUpgradeMetadata") or {},
                  lambda m: m.get("Status") == "OBSERVING", "the job switched to auto observing")
    analysis_id = meta.get("AnalysisId")
    assert isinstance(analysis_id, str) and _ANALYSIS_ID.match(analysis_id), (
        f"the observing job reports an AnalysisId of shape {type(analysis_id).__name__} "
        f"length {len(analysis_id or '')}, not ja- and a UUID"
    )

    live = glue.get_job_upgrade_analysis(jobName=job, analysisId=analysis_id)
    assert live["status"] == "OBSERVING", f"the live analysis reads {live['status']!r} before the delete"

    deleted = glue.delete_job(JobName=job)
    assert deleted["JobName"] == job, f"DeleteJob answered job name {deleted.get('JobName')!r}"
    gone = _refusal(lambda: glue.get_job(JobName=job))
    assert gone == ("EntityNotFoundException", "Job not found."), (
        f"reading the deleted job gave {gone!r}"
    )

    ended = _until(ctx, lambda: glue.get_job_upgrade_analysis(jobName=job, analysisId=analysis_id),
                   lambda a: a["status"] == "STOPPED", "deleting the job stopping its analysis", 180.0)
    assert (ended["jobName"], ended["analysisId"]) == (job, analysis_id), (
        "the stopped analysis read back under another job name or analysis id"
    )

    glue.create_job(Name=job, GlueVersion="4.0", Tags=_LABEL, **body)
    glue.update_job(JobName=job, JobUpdate={"GlueVersion": "auto", **body})
    renewed = _until(ctx, lambda: glue.get_job(JobName=job)["Job"].get("AutoUpgradeMetadata") or {},
                     lambda m: m.get("Status") == "OBSERVING", "the new job under the name observing")
    fresh_id = renewed.get("AnalysisId")
    assert isinstance(fresh_id, str) and _ANALYSIS_ID.match(fresh_id), (
        f"the new job reports an AnalysisId of shape {type(fresh_id).__name__}, not ja- and a UUID"
    )
    assert fresh_id != analysis_id, "the new job under the name reports the deleted job's analysis id"
    current = glue.get_job_upgrade_analysis(jobName=job, analysisId=fresh_id)
    assert current["status"] == "OBSERVING", f"the new job's analysis reads {current['status']!r}"
    old = glue.get_job_upgrade_analysis(jobName=job, analysisId=analysis_id)
    assert old["status"] == "STOPPED", (
        f"with a new job under the name, the deleted job's analysis reads {old['status']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
