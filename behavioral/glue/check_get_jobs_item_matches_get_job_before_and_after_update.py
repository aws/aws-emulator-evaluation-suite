"""get-jobs-item-matches-get-job-before-and-after-update."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-jobs-item-matches-get-job-before-and-after-update"
GROUP = "jobs"
SERVICES = ["glue"]

_SCRIPT = b"print('job definition only; never started')\n"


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


def _wait_for(ctx, read, done, what: str):
    """Re-read until ``done(value)`` holds, bounded by the check's remaining time; raise otherwise."""
    left = ctx.time_left() or 120.0
    deadline = time.monotonic() + max(20.0, min(120.0, left - 30.0))
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} never held; last read {value!r}")
        time.sleep(2.0)


def _listed(glue, name: str):
    """The GetJobs item named ``name``, walking every page, or None."""
    for page in glue.get_paginator("get_jobs").paginate():
        for job in page["Jobs"]:
            if job["Name"] == name:
                return job
    return None


def _create_job(glue, **kwargs) -> None:
    """CreateJob with a bounded retry while a just-created role is not yet visible to Glue."""
    for attempt in range(8):
        try:
            glue.create_job(**kwargs)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidInputException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """The job definition GetJobs lists for a job is the same document GetJob returns for it,
    field for field, both right after CreateJob and after UpdateJob changes it.

    Reference: https://docs.aws.amazon.com/glue/latest/webapi/API_GetJobs.html
    """
    glue = ctx.client("glue")
    iam = ctx.client("iam")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-gjobs-").lower()[:63]
    create_kwargs = {"Bucket": bucket}
    # S3 takes no LocationConstraint for its us-east-1 default Region.
    if ctx.region != "us-east-1":
        create_kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create_kwargs)
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_object(Bucket=bucket, Key="etl/main.py", Body=_SCRIPT)
    ctx.on_cleanup(_teardown(lambda: s3.delete_object(Bucket=bucket, Key="etl/main.py"), "NoSuchBucket"))
    script = f"s3://{bucket}/etl/main.py"

    role = ctx.unique_name("sim2real-gjobs-role-")[:64]
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "glue.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    reads = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "s3:GetObject",
                       "Resource": f"arn:aws:s3:::{bucket}/etl/*"}],
    }
    iam.put_role_policy(RoleName=role, PolicyName="read-script", PolicyDocument=json.dumps(reads))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="read-script"), "NoSuchEntity"))

    name = ctx.unique_name("sim2real-gjobs-job-")
    _create_job(
        glue,
        Name=name,
        Description="nightly orders rollup",
        Role=role_arn,
        Command={"Name": "glueetl", "ScriptLocation": script, "PythonVersion": "3"},
        DefaultArguments={"--job-language": "python", "--target": "orders"},
        GlueVersion="5.0",
        WorkerType="G.1X",
        NumberOfWorkers=2,
        Timeout=30,
        MaxRetries=1,
        ExecutionProperty={"MaxConcurrentRuns": 2},
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_teardown(lambda: glue.delete_job(JobName=name), "EntityNotFoundException"))

    direct = glue.get_job(JobName=name)["Job"]
    assert direct["Description"] == "nightly orders rollup", (
        f"GetJob Description was {direct.get('Description')!r}, expected 'nightly orders rollup'"
    )
    listed = _wait_for(ctx, lambda: _listed(glue, name), lambda j: j is not None,
                       f"GetJobs listing job {name}")
    assert listed == direct, (
        f"GetJobs item and GetJob differ on {sorted(k for k in set(listed) | set(direct) if listed.get(k) != direct.get(k))!r}: "
        f"listed {listed!r} vs direct {direct!r}"
    )

    glue.update_job(
        JobName=name,
        JobUpdate={
            "Description": "hourly orders rollup",
            "Role": role_arn,
            "Command": {"Name": "glueetl", "ScriptLocation": script, "PythonVersion": "3"},
            "DefaultArguments": {"--job-language": "python", "--target": "returns"},
            "GlueVersion": "5.0",
            "WorkerType": "G.1X",
            "NumberOfWorkers": 3,
            "Timeout": 45,
            "MaxRetries": 0,
        },
    )
    updated = _wait_for(
        ctx, lambda: glue.get_job(JobName=name)["Job"],
        lambda j: j.get("Description") == "hourly orders rollup",
        "GetJob showing the updated description",
    )
    assert updated["NumberOfWorkers"] == 3, f"updated NumberOfWorkers was {updated.get('NumberOfWorkers')!r}, expected 3"
    assert updated["DefaultArguments"]["--target"] == "returns", (
        f"updated DefaultArguments were {updated.get('DefaultArguments')!r}, expected --target=returns"
    )
    relisted = _wait_for(
        ctx, lambda: _listed(glue, name),
        lambda j: j is not None and j.get("Description") == "hourly orders rollup",
        f"GetJobs listing the updated job {name}",
    )
    assert relisted == updated, (
        f"after UpdateJob the GetJobs item and GetJob differ on "
        f"{sorted(k for k in set(relisted) | set(updated) if relisted.get(k) != updated.get(k))!r}: "
        f"listed {relisted!r} vs direct {updated!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
