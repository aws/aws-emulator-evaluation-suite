"""update-job-auto-version-without-retries-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-job-auto-version-without-retries-rejected"
GROUP = "job-upgrade-analysis"
SERVICES = ["glue"]

_MARK = "glue-auto-version-retries"
_ANALYSIS_ID = re.compile(r"ja-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _teardown(undo, *gone_codes: str):
    """Run ``undo()``; only the codes that mean the resource is already gone are swallowed."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return run_undo


def _refused(fn) -> tuple[str, str]:
    """``(code, message)`` of the refusal ``fn`` meets; an accepted call fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _poll(ctx, read, done, what: str):
    """Re-read until ``done(value)``, inside the check's remaining time; raises on timeout."""
    left = ctx.time_left()
    deadline = time.monotonic() + max(15.0, min(90.0, (left or 90.0) - 40.0))
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} never held; last read {value!r}")
        time.sleep(2)


def _stop_analysis(glue, job: str) -> None:
    """Stop the job's running upgrade analysis, if it has one, so the job is deleted while idle."""
    meta = glue.get_job(JobName=job)["Job"].get("AutoUpgradeMetadata") or {}
    analysis = meta.get("AnalysisId")
    if not analysis or meta.get("Status") == "STOPPED":
        return
    glue.stop_job_upgrade_analysis(jobName=job, analysisId=analysis)
    for _ in range(15):
        if glue.get_job_upgrade_analysis(jobName=job, analysisId=analysis)["status"] == "STOPPED":
            return
        time.sleep(2)
    raise AssertionError(f"the upgrade analysis on {job} did not reach STOPPED")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Switching a Spark ETL job to GlueVersion auto while its MaxRetries is 0 is refused and leaves
    the job pinned with no upgrade analysis; the same update with MaxRetries 1 is accepted.

    Reference: https://docs.aws.amazon.com/glue/latest/dg/auto-version-upgrades.html
    """
    glue = ctx.client("glue")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]

    bucket = ctx.unique_name("sim2real-glue-autov-")
    s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": _MARK}]})
    script_key = "jobs/rollup.py"
    s3.put_object(Bucket=bucket, Key=script_key, Body=b"print('daily rollup')\n")
    ctx.on_cleanup(_teardown(lambda: s3.delete_object(Bucket=bucket, Key=script_key), "NoSuchBucket"))

    role = ctx.unique_name("sim2real-glue-autov-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "glue.amazonaws.com"}, "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust), Tags=[{"Key": "sim2real", "Value": _MARK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    read_script = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "s3:GetObject", "Resource": f"arn:{partition}:s3:::{bucket}/jobs/*"}]}
    iam.put_role_policy(RoleName=role, PolicyName="read-job-script", PolicyDocument=json.dumps(read_script))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="read-job-script"), "NoSuchEntity",
    ))
    # fixed-wait: IAM propagation; nothing reports when Glue can see a new role
    time.sleep(12)

    job = ctx.unique_name("sim2real-glue-autov-")
    command = {"Name": "glueetl", "ScriptLocation": f"s3://{bucket}/{script_key}", "PythonVersion": "3"}
    base = {"Role": role_arn, "Command": command, "WorkerType": "G.1X", "NumberOfWorkers": 2}
    glue.create_job(Name=job, GlueVersion="4.0", MaxRetries=0, Tags={"sim2real": _MARK}, **base)
    ctx.on_cleanup(_teardown(lambda: glue.delete_job(JobName=job), "EntityNotFoundException"))
    ctx.on_cleanup(_teardown(lambda: _stop_analysis(glue, job), "EntityNotFoundException"))

    code, message = _refused(lambda: glue.update_job(
        JobName=job, JobUpdate={"GlueVersion": "auto", "MaxRetries": 0, **base},
    ))
    assert (code, message) == ("InvalidInputException", 'MaxRetries must be >= 1 when GlueVersion is "auto".'), (
        f"switching a job with MaxRetries 0 to auto answered {(code, message)!r}"
    )

    pinned = glue.get_job(JobName=job)["Job"]
    assert pinned["GlueVersion"] == "4.0", f"the refused update left GlueVersion {pinned['GlueVersion']!r}"
    assert pinned["MaxRetries"] == 0, f"the refused update left MaxRetries {pinned['MaxRetries']!r}"
    assert "AutoUpgradeMetadata" not in pinned, (
        f"the refused update left upgrade metadata {pinned['AutoUpgradeMetadata']!r}"
    )

    glue.update_job(JobName=job, JobUpdate={"GlueVersion": "auto", "MaxRetries": 1, **base})
    upgraded = _poll(
        ctx, lambda: glue.get_job(JobName=job)["Job"],
        lambda j: bool((j.get("AutoUpgradeMetadata") or {}).get("AnalysisId")),
        "an upgrade analysis on the job switched to auto with MaxRetries 1",
    )
    assert upgraded["GlueVersion"] == "auto", f"the accepted update left GlueVersion {upgraded['GlueVersion']!r}"
    assert upgraded["MaxRetries"] == 1, f"the accepted update left MaxRetries {upgraded['MaxRetries']!r}"
    assert upgraded["AutoUpgradeMetadata"]["SourceVersion"] == "4.0", (
        f"the analysis source version was {upgraded['AutoUpgradeMetadata']['SourceVersion']!r}"
    )
    analysis_id = upgraded["AutoUpgradeMetadata"]["AnalysisId"]
    assert isinstance(analysis_id, str) and _ANALYSIS_ID.fullmatch(analysis_id), (
        f"the job's AnalysisId of {len(str(analysis_id))} characters is not ja- followed by a UUID"
    )
    analysis = glue.get_job_upgrade_analysis(jobName=job, analysisId=analysis_id)
    assert analysis["analysisId"] == analysis_id and analysis["jobName"] == job, (
        "GetJobUpgradeAnalysis answered for another analysis or job than the one GetJob names"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
