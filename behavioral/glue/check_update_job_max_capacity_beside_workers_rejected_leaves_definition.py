"""update-job-max-capacity-beside-workers-rejected-leaves-definition."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-job-max-capacity-beside-workers-rejected-leaves-definition"
GROUP = "jobs"
SERVICES = ["glue"]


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


def _refusal(fn) -> tuple:
    """The (code, message) ``fn`` is refused with; an unexpected success raises, quoting it."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _listed(glue, name: str):
    for page in glue.get_paginator("get_jobs").paginate():
        for job in page["Jobs"]:
            if job["Name"] == name:
                return job
    return None


def _until(ctx, read, done, what: str):
    left = ctx.time_left() or 120.0
    deadline = time.monotonic() + max(20.0, min(120.0, left - 30.0))
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} never held; last read {value!r}")
        time.sleep(2.0)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateJob refuses MaxCapacity sent beside WorkerType and NumberOfWorkers, and neither GetJob
    nor GetJobs shows any part of the refused update; the same update without MaxCapacity applies.

    Reference: https://docs.aws.amazon.com/glue/latest/webapi/API_UpdateJob.html
    """
    glue = ctx.client("glue")
    iam = ctx.client("iam")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-ujcap-").lower()[:63]
    # S3 takes no LocationConstraint for its us-east-1 default Region.
    location = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **location)
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_object(Bucket=bucket, Key="jobs/rollup.py", Body=b"print('rollup')\n")
    ctx.on_cleanup(_teardown(lambda: s3.delete_object(Bucket=bucket, Key="jobs/rollup.py"), "NoSuchBucket"))
    command = {"Name": "glueetl", "ScriptLocation": f"s3://{bucket}/jobs/rollup.py", "PythonVersion": "3"}

    role = ctx.unique_name("sim2real-ujcap-role-")[:64]
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "glue.amazonaws.com"}, "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="script", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "s3:GetObject",
                                                 "Resource": f"arn:aws:s3:::{bucket}/jobs/*"}]}))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="script"),
                             "NoSuchEntity"))

    name = ctx.unique_name("sim2real-ujcap-job-")
    for attempt in range(8):
        try:
            glue.create_job(Name=name, Role=role_arn, Command=command, GlueVersion="5.0",
                            WorkerType="G.1X", NumberOfWorkers=2, Description="before",
                            Tags={"sim2real": CHECK})
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidInputException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(_teardown(lambda: glue.delete_job(JobName=name), "EntityNotFoundException"))
    original = glue.get_job(JobName=name)["Job"]
    _until(ctx, lambda: _listed(glue, name), lambda j: j == original, f"GetJobs listing job {name} as GetJob does")

    update = {"Role": role_arn, "Command": command, "GlueVersion": "5.0", "WorkerType": "G.1X",
              "NumberOfWorkers": 4, "Description": "after"}
    code, message = _refusal(lambda: glue.update_job(JobName=name, JobUpdate={**update, "MaxCapacity": 4.0}))
    assert (code, message) == ("InvalidInputException", "Please do not set Max Capacity if using Worker Type and Number of Workers."), (
        f"UpdateJob with MaxCapacity beside WorkerType was refused with {(code, message)!r}"
    )

    direct = glue.get_job(JobName=name)["Job"]
    assert direct == original, f"the refused update changed GetJob: {original!r} -> {direct!r}"
    listed = _listed(glue, name)
    assert listed == original, f"the refused update changed the GetJobs item: {original!r} -> {listed!r}"

    glue.update_job(JobName=name, JobUpdate=update)
    applied = _until(ctx, lambda: glue.get_job(JobName=name)["Job"],
                     lambda j: j.get("Description") == "after", "GetJob showing the accepted update")
    assert applied["NumberOfWorkers"] == 4, f"accepted update left NumberOfWorkers {applied.get('NumberOfWorkers')!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
