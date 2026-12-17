"""start-job-upgrade-analysis-consent-outside-enum-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-job-upgrade-analysis-consent-outside-enum-rejected"
GROUP = "validation"
SERVICES = ["glue"]

_TAGS = [{"Key": "sim2real", "Value": "glue-upgrade-consent"}]


def _guarded(undo, *gone: str):
    """Run ``undo``; only the codes in ``gone`` mean the resource is already deleted."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return call


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the refusal ``fn`` draws; a call that succeeds fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the consent was expected to be refused but returned {answer!r}")


def _observing_analysis(ctx, glue, job: str) -> str:
    """Poll the job until it names an upgrade analysis, within the check's remaining time."""
    left = ctx.time_left()
    budget = 120.0 if left is None else max(15.0, min(120.0, left - 60.0))
    deadline = time.monotonic() + budget
    while True:
        meta = glue.get_job(JobName=job)["Job"].get("AutoUpgradeMetadata") or {}
        if meta.get("AnalysisId"):
            return meta["AnalysisId"]
        if time.monotonic() > deadline:
            raise AssertionError(f"the job switched to auto named no upgrade analysis in {budget:.0f}s: {meta!r}")
        time.sleep(2)


def _enum_message(value: str) -> str:
    return (
        f"1 validation error detected: Value '{value}' at 'upgradeConsent' failed to satisfy "
        "constraint: Member must satisfy enum value set: [APPROVE, DECLINE]"
    )


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """StartJobUpgradeAnalysis takes only APPROVE or DECLINE as consent: any other value, including
    a lower-case one, fails enum validation, while both legal values reach the analysis state check
    and an observing analysis stays OBSERVING throughout.
    """
    glue = ctx.client("glue")
    iam = ctx.client("iam")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-behav-consent-")
    # us-east-1 is the one region where CreateBucket takes no LocationConstraint
    placement = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **placement)
    ctx.on_cleanup(_guarded(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_object(Bucket=bucket, Key="etl/consent.py", Body=b"print('consent sample')\n")
    ctx.on_cleanup(_guarded(lambda: s3.delete_object(Bucket=bucket, Key="etl/consent.py"), "NoSuchBucket"))

    role = ctx.unique_name("sim2real-behav-consent-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "glue.amazonaws.com"}, "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust), Tags=_TAGS)["Role"]["Arn"]
    ctx.on_cleanup(_guarded(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    partition = role_arn.split(":")[1]
    read_script = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "s3:GetObject", "Resource": f"arn:{partition}:s3:::{bucket}/etl/*"}]}
    iam.put_role_policy(RoleName=role, PolicyName="script-read", PolicyDocument=json.dumps(read_script))
    ctx.on_cleanup(_guarded(lambda: iam.delete_role_policy(RoleName=role, PolicyName="script-read"), "NoSuchEntity"))
    # fixed-wait: IAM propagation; the analysis starts only once Glue can assume the new role
    time.sleep(15)

    job = ctx.unique_name("sim2real-behav-consent-")
    spec = {
        "Role": role_arn, "WorkerType": "G.1X", "NumberOfWorkers": 2, "MaxRetries": 1,
        "Command": {"Name": "glueetl", "ScriptLocation": f"s3://{bucket}/etl/consent.py", "PythonVersion": "3"},
    }
    glue.create_job(Name=job, GlueVersion="4.0", Tags={"sim2real": "glue-upgrade-consent"}, **spec)
    ctx.on_cleanup(_guarded(lambda: glue.delete_job(JobName=job), "EntityNotFoundException"))
    glue.update_job(JobName=job, JobUpdate={"GlueVersion": "auto", **spec})
    analysis = _observing_analysis(ctx, glue, job)
    ctx.on_cleanup(_guarded(lambda: glue.stop_job_upgrade_analysis(jobName=job, analysisId=analysis),
                            "EntityNotFoundException"))
    before = glue.get_job_upgrade_analysis(jobName=job, analysisId=analysis)
    assert before["status"] == "OBSERVING", f"a fresh analysis reported {before['status']!r}"

    for value in ("DEFER", "approve"):
        got = _refusal(lambda v=value: glue.start_job_upgrade_analysis(
            jobName=job, analysisId=analysis, upgradeConsent=v))
        assert got == ("ValidationException", _enum_message(value)), (
            f"consent {value!r} drew {got!r}"
        )

    state_refusal = (
        "ValidationException",
        f"Cannot record upgrade consent for analysis {analysis}: it is not awaiting consent "
        "(current status: OBSERVING).",
    )
    for value in ("APPROVE", "DECLINE"):
        got = _refusal(lambda v=value: glue.start_job_upgrade_analysis(
            jobName=job, analysisId=analysis, upgradeConsent=v))
        assert got == state_refusal, f"the legal consent {value!r} drew {got!r}"

    after = glue.get_job_upgrade_analysis(jobName=job, analysisId=analysis)
    assert (after["status"], after["targetVersion"]) == ("OBSERVING", before["targetVersion"]), (
        f"after four refused consents the analysis read {after['status']!r} targeting "
        f"{after['targetVersion']!r}, expected OBSERVING targeting {before['targetVersion']!r}"
    )
    meta = glue.get_job(JobName=job)["Job"]["AutoUpgradeMetadata"]
    assert (meta["AnalysisId"] == analysis, meta["Status"]) == (True, "OBSERVING"), (
        f"the job's own view of its analysis was status {meta['Status']!r}, same id {meta['AnalysisId'] == analysis}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
