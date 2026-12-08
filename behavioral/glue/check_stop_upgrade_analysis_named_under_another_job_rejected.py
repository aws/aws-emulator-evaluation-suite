"""stop-upgrade-analysis-named-under-another-job-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "stop-upgrade-analysis-named-under-another-job-rejected"
GROUP = "job-upgrade-analysis"
SERVICES = ["glue"]

_TAGS = {"sim2real": "glue-upgrade-stop-scope"}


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
    """The (code, message) ``fn`` is refused with; a success raises, quoting what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _analysis_of(ctx, glue, job: str) -> str:
    """The analysis id the job reports once it is switched to auto, within the remaining budget."""
    left = ctx.time_left()
    deadline = time.monotonic() + (60.0 if left is None else max(10.0, min(60.0, left - 30.0)))
    while True:
        meta = glue.get_job(JobName=job)["Job"].get("AutoUpgradeMetadata") or {}
        if meta.get("AnalysisId"):
            return meta["AnalysisId"]
        if time.monotonic() > deadline:
            raise AssertionError(f"job switched to auto reported no analysis id; metadata {meta!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An upgrade analysis is stopped only under the job it belongs to: naming it under another job
    is refused as not found and leaves it observing, and the same stop under its own job succeeds.
    """
    glue = ctx.client("glue")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")

    bucket = ctx.unique_name("sim2real-behav-glue-stp-")
    s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_object(Bucket=bucket, Key="code/load.py", Body=b"print('load step')\n")
    ctx.on_cleanup(_teardown(lambda: s3.delete_object(Bucket=bucket, Key="code/load.py"), "NoSuchBucket"))

    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]
    role = ctx.unique_name("sim2real-behav-glue-stp-")
    trust = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": {"Service": "glue.amazonaws.com"}, "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": k, "Value": v} for k, v in _TAGS.items()],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    read_code = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "s3:GetObject", "Resource": f"arn:{partition}:s3:::{bucket}/code/*"}]}
    iam.put_role_policy(RoleName=role, PolicyName="read-load-script", PolicyDocument=json.dumps(read_code))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="read-load-script"),
                             "NoSuchEntity"))
    # fixed-wait: IAM propagation; no read reports when Glue can assume a new role
    time.sleep(15)

    spec = {
        "Role": role_arn, "WorkerType": "G.1X", "NumberOfWorkers": 2, "MaxRetries": 1,
        "Command": {"Name": "glueetl", "ScriptLocation": f"s3://{bucket}/code/load.py", "PythonVersion": "3"},
    }
    owner = ctx.unique_name("sim2real-behav-glue-stp-a-")
    other = ctx.unique_name("sim2real-behav-glue-stp-b-")
    for name in (owner, other):
        glue.create_job(Name=name, GlueVersion="4.0", Tags=_TAGS, **spec)
        ctx.on_cleanup(_teardown(lambda n=name: glue.delete_job(JobName=n), "EntityNotFoundException"))
    glue.update_job(JobName=owner, JobUpdate={"GlueVersion": "auto", **spec})
    analysis = _analysis_of(ctx, glue, owner)
    before = glue.get_job_upgrade_analysis(jobName=owner, analysisId=analysis)
    assert before["status"] == "OBSERVING", f"the owner's analysis started as {before['status']!r}"

    code, message = _refusal(lambda: glue.stop_job_upgrade_analysis(jobName=other, analysisId=analysis))
    assert code == "EntityNotFoundException", f"stopping under another job gave {code!r}: {message!r}"
    assert message == "AnalysisId for job name is not found", f"refusal message was {message!r}"

    held = glue.get_job_upgrade_analysis(jobName=owner, analysisId=analysis)
    assert held["status"] == "OBSERVING", f"the refused stop still moved the analysis to {held['status']!r}"
    owner_meta = glue.get_job(JobName=owner)["Job"]["AutoUpgradeMetadata"]
    assert owner_meta["Status"] == "OBSERVING", f"the owner job reports {owner_meta['Status']!r} after the refusal"
    other_meta = glue.get_job(JobName=other)["Job"].get("AutoUpgradeMetadata")
    assert other_meta is None, f"the job still pinned to 4.0 gained upgrade metadata {other_meta!r}"

    glue.stop_job_upgrade_analysis(jobName=owner, analysisId=analysis)
    left = ctx.time_left()
    deadline = time.monotonic() + (60.0 if left is None else max(10.0, min(60.0, left - 30.0)))
    status = glue.get_job_upgrade_analysis(jobName=owner, analysisId=analysis)["status"]
    while status != "STOPPED":
        assert time.monotonic() < deadline, f"the stop under the owner job left status {status!r}"
        time.sleep(2)
        status = glue.get_job_upgrade_analysis(jobName=owner, analysisId=analysis)["status"]


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
