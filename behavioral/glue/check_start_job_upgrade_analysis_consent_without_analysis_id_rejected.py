"""start-job-upgrade-analysis-consent-without-analysis-id-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-job-upgrade-analysis-consent-without-analysis-id-rejected"
GROUP = "validation"
SERVICES = ["glue"]

_TAGS = [{"Key": "sim2real", "Value": "glue-upgrade-pairing"}]


def _undo_unless_gone(undo, *gone: str):
    """A teardown that re-raises every error but the resource's own not-found codes."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return call


def _refused_with(fn) -> tuple[str, str]:
    """The error code and message ``fn`` is refused with; acceptance fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request was expected to be refused but returned {answer!r}")


def _wait_analysis_id(ctx, glue, job: str) -> str:
    """The analysis id the job reports once it has one; bounded by the time the check has left."""
    left = ctx.time_left()
    budget = 120.0 if left is None else max(15.0, min(120.0, left - 60.0))
    deadline = time.monotonic() + budget
    while True:
        meta = glue.get_job(JobName=job)["Job"].get("AutoUpgradeMetadata") or {}
        if meta.get("AnalysisId"):
            return meta["AnalysisId"]
        if time.monotonic() > deadline:
            raise AssertionError(f"no upgrade analysis was named on the auto job within {budget:.0f}s: {meta!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """StartJobUpgradeAnalysis needs analysisId and upgradeConsent together: either one alone is
    refused with InvalidInputException naming the other, while the pair reaches the analysis state
    check, and the observing analysis is left unchanged.
    """
    glue = ctx.client("glue")
    iam = ctx.client("iam")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-behav-pairing-")
    # us-east-1 is the one region where CreateBucket takes no LocationConstraint
    location = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **location)
    ctx.on_cleanup(_undo_unless_gone(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_object(Bucket=bucket, Key="jobs/pairing.py", Body=b"print('pairing sample')\n")
    ctx.on_cleanup(_undo_unless_gone(lambda: s3.delete_object(Bucket=bucket, Key="jobs/pairing.py"),
                                     "NoSuchBucket"))

    role = ctx.unique_name("sim2real-behav-pairing-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "glue.amazonaws.com"}, "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust), Tags=_TAGS)["Role"]["Arn"]
    ctx.on_cleanup(_undo_unless_gone(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    script_arn = f"arn:{role_arn.split(':')[1]}:s3:::{bucket}/jobs/*"
    policy = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "s3:GetObject", "Resource": script_arn}]}
    iam.put_role_policy(RoleName=role, PolicyName="pairing-script", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_undo_unless_gone(lambda: iam.delete_role_policy(RoleName=role, PolicyName="pairing-script"),
                                     "NoSuchEntity"))
    # fixed-wait: IAM propagation; Glue opens the analysis only once it can assume the role
    time.sleep(15)

    job = ctx.unique_name("sim2real-behav-pairing-")
    job_shape = {
        "Role": role_arn, "WorkerType": "G.1X", "NumberOfWorkers": 2, "MaxRetries": 1,
        "Command": {"Name": "glueetl", "ScriptLocation": f"s3://{bucket}/jobs/pairing.py", "PythonVersion": "3"},
    }
    glue.create_job(Name=job, GlueVersion="4.0", Tags={"sim2real": "glue-upgrade-pairing"}, **job_shape)
    ctx.on_cleanup(_undo_unless_gone(lambda: glue.delete_job(JobName=job), "EntityNotFoundException"))
    glue.update_job(JobName=job, JobUpdate={"GlueVersion": "auto", **job_shape})
    analysis = _wait_analysis_id(ctx, glue, job)
    ctx.on_cleanup(_undo_unless_gone(lambda: glue.stop_job_upgrade_analysis(jobName=job, analysisId=analysis),
                                     "EntityNotFoundException"))

    got = _refused_with(lambda: glue.start_job_upgrade_analysis(jobName=job, upgradeConsent="APPROVE"))
    assert got == ("InvalidInputException", "AnalysisId is required when UpgradeConsent is provided."), (
        f"a consent with no analysis id drew {got!r}"
    )
    got = _refused_with(lambda: glue.start_job_upgrade_analysis(jobName=job, analysisId=analysis))
    assert got == ("InvalidInputException", "UpgradeConsent is required when AnalysisId is provided."), (
        f"an analysis id with no consent drew {got!r}"
    )

    got = _refused_with(lambda: glue.start_job_upgrade_analysis(
        jobName=job, analysisId=analysis, upgradeConsent="APPROVE"))
    assert got == ("ValidationException",
                   f"Cannot record upgrade consent for analysis {analysis}: it is not awaiting consent "
                   "(current status: OBSERVING)."), f"the complete pair drew {got!r}"

    view = glue.get_job_upgrade_analysis(jobName=job, analysisId=analysis)
    assert (view["jobName"], view["analysisId"] == analysis, view["status"]) == (job, True, "OBSERVING"), (
        f"after the refused requests the analysis read job {view['jobName']!r}, status {view['status']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
