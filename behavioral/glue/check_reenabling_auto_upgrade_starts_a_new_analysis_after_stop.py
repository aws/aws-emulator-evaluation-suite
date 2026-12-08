"""reenabling-auto-upgrade-starts-a-new-analysis-after-stop."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "reenabling-auto-upgrade-starts-a-new-analysis-after-stop"
GROUP = "job-upgrade-analysis"
SERVICES = ["glue"]

_ANALYSIS_ID = re.compile(r"^ja-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
_VERSION = re.compile(r"^[0-9]+\.[0-9]+$")
_TAG = [{"Key": "sim2real", "Value": "glue-upgrade-analysis"}]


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


def _wait_for(ctx, read, done, what: str, floor_s: float = 60.0):
    """Re-read until ``done(value)`` holds, within the check's remaining budget."""
    left = ctx.time_left()
    budget = floor_s if left is None else max(10.0, min(floor_s, left - 30.0))
    deadline = time.monotonic() + budget
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not hold within {budget:.0f}s; last read {value!r}")
        time.sleep(2)


def _upgrade_meta(glue, job: str) -> dict:
    return glue.get_job(JobName=job)["Job"].get("AutoUpgradeMetadata") or {}


@tags("axis:happy-path", "cap:c3", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Stopping an auto-upgrade analysis leaves it STOPPED for good, and switching the job to a pinned
    version and back to auto starts a second, distinct analysis that can be stopped on its own.
    """
    glue = ctx.client("glue")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")

    bucket = ctx.unique_name("sim2real-behav-glue-upg-")
    s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_object(Bucket=bucket, Key="etl/nightly.py", Body=b"print('nightly totals')\n")
    ctx.on_cleanup(_teardown(lambda: s3.delete_object(Bucket=bucket, Key="etl/nightly.py"), "NoSuchBucket"))

    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]
    role = ctx.unique_name("sim2real-behav-glue-upg-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "glue.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust), Tags=_TAG)["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    script_read = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "s3:GetObject",
                       "Resource": f"arn:{partition}:s3:::{bucket}/etl/*"}],
    }
    iam.put_role_policy(RoleName=role, PolicyName="read-etl-script", PolicyDocument=json.dumps(script_read))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="read-etl-script"),
                             "NoSuchEntity"))

    # fixed-wait: IAM propagation; no read reports when Glue can assume a new role
    time.sleep(15)

    job = ctx.unique_name("sim2real-behav-glue-upg-")
    command = {"Name": "glueetl", "ScriptLocation": f"s3://{bucket}/etl/nightly.py", "PythonVersion": "3"}
    shape = {"Role": role_arn, "Command": command, "WorkerType": "G.1X", "NumberOfWorkers": 2, "MaxRetries": 1}
    glue.create_job(Name=job, GlueVersion="4.0", Tags={"sim2real": "glue-upgrade-analysis"}, **shape)
    ctx.on_cleanup(_teardown(lambda: glue.delete_job(JobName=job), "EntityNotFoundException"))

    glue.update_job(JobName=job, JobUpdate={"GlueVersion": "auto", **shape})
    first_meta = _wait_for(ctx, lambda: _upgrade_meta(glue, job), lambda m: bool(m.get("AnalysisId")),
                           "an analysis id on the job switched to auto")
    first = first_meta["AnalysisId"]
    assert _ANALYSIS_ID.match(first), f"the job's analysis id {first!r} is not of the form ja-<uuid>"
    assert first_meta["Status"] == "OBSERVING", f"a fresh analysis reported status {first_meta['Status']!r}"
    assert first_meta["SourceVersion"] == "4.0", f"source version was {first_meta['SourceVersion']!r}, not 4.0"

    analysis = glue.get_job_upgrade_analysis(jobName=job, analysisId=first)
    assert (analysis["jobName"], analysis["analysisId"]) == (job, first), (
        f"the analysis read back named job/id {analysis['jobName']!r}/{analysis['analysisId']!r}"
    )
    assert analysis["analysisType"] == "AUTO_UPGRADE", f"analysis type was {analysis['analysisType']!r}"
    assert _VERSION.match(analysis["targetVersion"]) and analysis["targetVersion"] != "4.0", (
        f"the target version {analysis['targetVersion']!r} is no later Glue version"
    )

    stopped = glue.stop_job_upgrade_analysis(jobName=job, analysisId=first)
    stopped.pop("ResponseMetadata", None)
    assert stopped == {}, f"StopJobUpgradeAnalysis answered {stopped!r}, expected an empty object"
    after = _wait_for(ctx, lambda: glue.get_job_upgrade_analysis(jobName=job, analysisId=first),
                      lambda a: a["status"] == "STOPPED", "the stopped analysis reading STOPPED")
    assert after["targetVersion"] == analysis["targetVersion"], (
        f"stopping changed the target version from {analysis['targetVersion']!r} to {after['targetVersion']!r}"
    )
    job_view = glue.get_job(JobName=job)["Job"]
    assert job_view["AutoUpgradeMetadata"]["AnalysisId"] == first, "the job no longer names the stopped analysis"
    assert job_view["AutoUpgradeMetadata"]["Status"] == "STOPPED", (
        f"the job reports its stopped analysis as {job_view['AutoUpgradeMetadata']['Status']!r}"
    )
    assert job_view["GlueVersion"] == "auto", f"stopping changed GlueVersion to {job_view['GlueVersion']!r}"

    glue.update_job(JobName=job, JobUpdate={"GlueVersion": "4.0", **shape})
    glue.update_job(JobName=job, JobUpdate={"GlueVersion": "auto", **shape})
    second_meta = _wait_for(ctx, lambda: _upgrade_meta(glue, job),
                            lambda m: m.get("AnalysisId") not in (None, first),
                            "a new analysis id after switching the job back to auto")
    second = second_meta["AnalysisId"]
    assert _ANALYSIS_ID.match(second), f"the second analysis id {second!r} is not of the form ja-<uuid>"
    assert second_meta["Status"] == "OBSERVING", f"the second analysis reported {second_meta['Status']!r}"

    glue.stop_job_upgrade_analysis(jobName=job, analysisId=second)
    _wait_for(ctx, lambda: glue.get_job_upgrade_analysis(jobName=job, analysisId=second),
              lambda a: a["status"] == "STOPPED", "the second analysis reading STOPPED")
    old = glue.get_job_upgrade_analysis(jobName=job, analysisId=first)
    assert old["status"] == "STOPPED", f"the first analysis moved from STOPPED to {old['status']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
