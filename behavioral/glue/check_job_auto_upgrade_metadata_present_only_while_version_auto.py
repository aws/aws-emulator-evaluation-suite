"""job-auto-upgrade-metadata-present-only-while-version-auto."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "job-auto-upgrade-metadata-present-only-while-version-auto"
GROUP = "job-upgrade-analysis"
SERVICES = ["glue"]

_PINNED = "4.0"
_ANALYSIS_ID = re.compile(r"ja-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_STATUSES = {"OBSERVING", "UPGRADING", "UPGRADE_SUCCEEDED", "UPGRADE_FAILED", "STOPPED", "WAITING_FOR_CONSENT"}
_LABEL = {"sim2real": "glue-auto-version-metadata"}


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


def _poll(ctx, read, ok, what: str):
    """Read until ``ok(value)`` holds, inside the check's remaining time; raise quoting the last read."""
    left = ctx.time_left()
    deadline = time.monotonic() + (90.0 if left is None else max(10.0, min(90.0, left - 30.0)))
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not hold before the deadline; last read {value!r}")
        time.sleep(2)


def _version_key(text: str) -> tuple:
    return tuple(int(part) for part in text.split("."))


@tags("axis:happy-path", "cap:c3", "concern:representation", "plane:control")
def run(ctx) -> None:
    """GetJob carries AutoUpgradeMetadata only while GlueVersion is auto: its source version is the
    version the job left, its target and analysis id match the analysis, and pinning removes it.

    Reference: https://docs.aws.amazon.com/glue/latest/webapi/API_AutoUpgradeMetadata.html
    """
    glue = ctx.client("glue")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]

    bucket = ctx.unique_name("sim2real-glue-autover-")
    s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    script_key = "jobs/daily_rollup.py"
    s3.put_object(Bucket=bucket, Key=script_key, Body=b"print('daily rollup')\n")
    ctx.on_cleanup(_teardown(lambda: s3.delete_object(Bucket=bucket, Key=script_key), "NoSuchBucket"))

    role_name = ctx.unique_name("sim2real-glue-autover-")
    assume = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": {"Service": "glue.amazonaws.com"}, "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(assume),
        Tags=[{"Key": k, "Value": v} for k, v in _LABEL.items()],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    read_script = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "s3:GetObject", "Resource": f"arn:{partition}:s3:::{bucket}/jobs/*"}]}
    iam.put_role_policy(RoleName=role_name, PolicyName="script-read", PolicyDocument=json.dumps(read_script))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="script-read"),
                             "NoSuchEntity"))
    # fixed-wait: IAM propagation; nothing reports when Glue can assume a just-created role
    time.sleep(15)

    job = ctx.unique_name("sim2real-glue-autover-")
    definition = {
        "Role": role_arn,
        "Command": {"Name": "glueetl", "ScriptLocation": f"s3://{bucket}/{script_key}", "PythonVersion": "3"},
        "WorkerType": "G.1X",
        "NumberOfWorkers": 2,
        "MaxRetries": 1,
    }
    glue.create_job(Name=job, GlueVersion=_PINNED, Tags=dict(_LABEL), **definition)
    ctx.on_cleanup(_teardown(lambda: glue.delete_job(JobName=job), "EntityNotFoundException"))

    pinned = glue.get_job(JobName=job)["Job"]
    assert "AutoUpgradeMetadata" not in pinned, (
        f"a job pinned to {_PINNED} reports AutoUpgradeMetadata {pinned['AutoUpgradeMetadata']!r}"
    )

    glue.update_job(JobName=job, JobUpdate={"GlueVersion": "auto", **definition})
    meta = _poll(ctx, lambda: glue.get_job(JobName=job)["Job"].get("AutoUpgradeMetadata") or {},
                 lambda m: bool(m.get("AnalysisId")) and bool(m.get("TargetVersion")),
                 "GetJob naming an analysis and a target version")
    assert meta["SourceVersion"] == _PINNED, (
        f"SourceVersion was {meta['SourceVersion']!r}, not the version {_PINNED!r} the job ran before auto"
    )
    assert _ANALYSIS_ID.fullmatch(meta["AnalysisId"]), f"AnalysisId {meta['AnalysisId']!r} is not a ja- UUID id"
    assert meta.get("Status") in _STATUSES, f"AutoUpgradeMetadata Status {meta.get('Status')!r} is not a lifecycle status"
    assert _version_key(meta["TargetVersion"]) > _version_key(_PINNED), (
        f"TargetVersion {meta['TargetVersion']!r} is not later than the source version {_PINNED!r}"
    )

    analysis = glue.get_job_upgrade_analysis(jobName=job, analysisId=meta["AnalysisId"])
    assert analysis["targetVersion"] == meta["TargetVersion"], (
        f"the analysis targets {analysis['targetVersion']!r} while GetJob reports {meta['TargetVersion']!r}"
    )
    assert analysis["analysisId"] == meta["AnalysisId"], (
        f"GetJobUpgradeAnalysis returned id {analysis['analysisId']!r} for the id {meta['AnalysisId']!r} GetJob names"
    )
    assert analysis["jobName"] == job, "the analysis GetJob names belongs to a different job"

    glue.update_job(JobName=job, JobUpdate={"GlueVersion": _PINNED, **definition})
    repinned = _poll(ctx, lambda: glue.get_job(JobName=job)["Job"],
                     lambda j: "AutoUpgradeMetadata" not in j,
                     "GetJob dropping AutoUpgradeMetadata once the job is pinned again")
    assert repinned["GlueVersion"] == _PINNED, f"the re-pinned job reports GlueVersion {repinned['GlueVersion']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
