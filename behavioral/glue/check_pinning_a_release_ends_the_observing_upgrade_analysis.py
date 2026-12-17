"""pinning-a-release-ends-the-observing-upgrade-analysis."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "pinning-a-release-ends-the-observing-upgrade-analysis"
GROUP = "job-auto-version"
SERVICES = ["glue"]

_LABEL = {"sim2real": "glue-auto-version-pin"}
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
    """Setting an auto-upgrading job back to a fixed GlueVersion stops its observing analysis:
    the analysis reads STOPPED and the job reads back the release it was pinned to, with no
    upgrade metadata.

    Reference: https://docs.aws.amazon.com/glue/latest/dg/auto-version-upgrades-managing-auto-upgrade.html
    Reference: https://docs.aws.amazon.com/glue/latest/dg/auto-version-upgrades-monitoring-auto-upgrades.html
    """
    glue = ctx.client("glue")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]

    bucket = ctx.unique_name("sim2real-behav-glue-pin-")
    s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_object(Bucket=bucket, Key="src/rollup.py", Body=b"print('rollup')\n")
    ctx.on_cleanup(_teardown(lambda: s3.delete_object(Bucket=bucket, Key="src/rollup.py"), "NoSuchBucket"))

    role = ctx.unique_name("sim2real-behav-glue-pin-")
    trust = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": {"Service": "glue.amazonaws.com"}, "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": "glue-auto-version-pin"}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    read_src = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "s3:GetObject", "Resource": f"arn:{partition}:s3:::{bucket}/src/*"}]}
    iam.put_role_policy(RoleName=role, PolicyName="read-src", PolicyDocument=json.dumps(read_src))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="read-src"),
                             "NoSuchEntity"))
    # fixed-wait: IAM propagation; no read reports when Glue can assume a new role
    time.sleep(10)

    job = ctx.unique_name("sim2real-behav-glue-pin-")
    body = {"Role": role_arn, "MaxRetries": 2, "WorkerType": "G.1X", "NumberOfWorkers": 2,
            "Command": {"Name": "glueetl", "ScriptLocation": f"s3://{bucket}/src/rollup.py",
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

    glue.update_job(JobName=job, JobUpdate={"GlueVersion": "4.0", **body})
    ended = _until(ctx, lambda: glue.get_job_upgrade_analysis(jobName=job, analysisId=analysis_id),
                   lambda a: a["status"] == "STOPPED", "pinning 4.0 stopping the analysis")
    assert (ended["jobName"], ended["analysisId"]) == (job, analysis_id), (
        f"the analysis read back named {ended['jobName']!r}/{ended['analysisId']!r}"
    )
    assert ended["sourceVersion"] == "4.0", f"the stopped analysis names source {ended['sourceVersion']!r}"

    pinned = glue.get_job(JobName=job)["Job"]
    assert pinned["GlueVersion"] == "4.0", f"the pinned job reads GlueVersion {pinned['GlueVersion']!r}"
    assert pinned["MaxRetries"] == 2, f"pinning changed MaxRetries to {pinned['MaxRetries']!r}"
    after = pinned.get("AutoUpgradeMetadata")
    assert after is None, f"the pinned job still reports upgrade metadata {after!r}"

    again = glue.get_job_upgrade_analysis(jobName=job, analysisId=analysis_id)
    assert again["status"] == "STOPPED", f"a later read of the ended analysis gave {again['status']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
