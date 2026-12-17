"""update-job-to-auto-with-zero-max-retries-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-job-to-auto-with-zero-max-retries-rejected"
GROUP = "validation"
SERVICES = ["glue"]

_TAGS = [{"Key": "sim2real", "Value": "glue-auto-retries"}]


def _tolerant_of(undo, *absent: str):
    """Wrap ``undo`` so that only the resource's own not-found codes pass silently."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in absent:
                raise

    return call


def _refusal_of(fn) -> tuple[str, str]:
    """Code and message of the refusal; a success fails the check, quoting what came back."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the update was expected to be refused but returned {answer!r}")


def _until_analysis(ctx, glue, job: str) -> dict:
    """Read the job until its auto-upgrade metadata names an analysis, within the time left."""
    left = ctx.time_left()
    budget = 120.0 if left is None else max(15.0, min(120.0, left - 60.0))
    deadline = time.monotonic() + budget
    while True:
        meta = glue.get_job(JobName=job)["Job"].get("AutoUpgradeMetadata") or {}
        if meta.get("AnalysisId"):
            return meta
        if time.monotonic() > deadline:
            raise AssertionError(f"the job named no upgrade analysis within {budget:.0f}s: {meta!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Switching a job to GlueVersion auto with MaxRetries 0 is refused and leaves it pinned, with no
    upgrade analysis; the same switch with MaxRetries 1 is accepted and opens an OBSERVING analysis.
    """
    glue = ctx.client("glue")
    iam = ctx.client("iam")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-behav-retries-")
    # us-east-1 is the one region where CreateBucket takes no LocationConstraint
    where = {} if ctx.region == "us-east-1" else {"CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **where)
    ctx.on_cleanup(_tolerant_of(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_object(Bucket=bucket, Key="code/retries.py", Body=b"print('retry sample')\n")
    ctx.on_cleanup(_tolerant_of(lambda: s3.delete_object(Bucket=bucket, Key="code/retries.py"), "NoSuchBucket"))

    role = ctx.unique_name("sim2real-behav-retries-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "glue.amazonaws.com"}, "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust), Tags=_TAGS)["Role"]["Arn"]
    ctx.on_cleanup(_tolerant_of(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    grant = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "s3:GetObject",
        "Resource": f"arn:{role_arn.split(':')[1]}:s3:::{bucket}/code/*"}]}
    iam.put_role_policy(RoleName=role, PolicyName="retries-script", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_tolerant_of(lambda: iam.delete_role_policy(RoleName=role, PolicyName="retries-script"),
                                "NoSuchEntity"))
    # fixed-wait: IAM propagation; the accepted switch opens its analysis only once the role is assumable
    time.sleep(15)

    job = ctx.unique_name("sim2real-behav-retries-")
    base = {
        "Role": role_arn, "WorkerType": "G.1X", "NumberOfWorkers": 2,
        "Command": {"Name": "glueetl", "ScriptLocation": f"s3://{bucket}/code/retries.py", "PythonVersion": "3"},
    }
    glue.create_job(Name=job, GlueVersion="4.0", MaxRetries=0, Tags={"sim2real": "glue-auto-retries"}, **base)
    ctx.on_cleanup(_tolerant_of(lambda: glue.delete_job(JobName=job), "EntityNotFoundException"))

    got = _refusal_of(lambda: glue.update_job(
        JobName=job, JobUpdate={"GlueVersion": "auto", "MaxRetries": 0, **base}))
    assert got == ("InvalidInputException", 'MaxRetries must be >= 1 when GlueVersion is "auto".'), (
        f"switching to auto with MaxRetries 0 drew {got!r}"
    )
    pinned = glue.get_job(JobName=job)["Job"]
    assert (pinned["GlueVersion"], pinned["MaxRetries"]) == ("4.0", 0), (
        f"after the refused switch the job read GlueVersion {pinned['GlueVersion']!r}, "
        f"MaxRetries {pinned['MaxRetries']!r}, expected 4.0 and 0"
    )
    assert "AutoUpgradeMetadata" not in pinned, (
        f"the refused switch left upgrade metadata on the job: {pinned['AutoUpgradeMetadata']!r}"
    )

    glue.update_job(JobName=job, JobUpdate={"GlueVersion": "auto", "MaxRetries": 1, **base})
    meta = _until_analysis(ctx, glue, job)
    analysis = meta["AnalysisId"]
    ctx.on_cleanup(_tolerant_of(lambda: glue.stop_job_upgrade_analysis(jobName=job, analysisId=analysis),
                                "EntityNotFoundException"))
    assert (meta["Status"], meta["SourceVersion"]) == ("OBSERVING", "4.0"), (
        f"the accepted switch opened an analysis reading {meta['Status']!r} from {meta['SourceVersion']!r}"
    )
    now = glue.get_job(JobName=job)["Job"]
    assert (now["GlueVersion"], now["MaxRetries"]) == ("auto", 1), (
        f"after the accepted switch the job read {now['GlueVersion']!r} with MaxRetries {now['MaxRetries']!r}"
    )
    record = glue.get_job_upgrade_analysis(jobName=job, analysisId=analysis)
    assert (record["status"], record["sourceVersion"]) == ("OBSERVING", "4.0"), (
        f"the analysis read by id was {record['status']!r} from {record['sourceVersion']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
