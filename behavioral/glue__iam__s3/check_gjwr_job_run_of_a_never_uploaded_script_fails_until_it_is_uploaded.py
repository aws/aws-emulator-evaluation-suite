"""gjwr-job-run-of-a-never-uploaded-script-fails-until-it-is-uploaded."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "gjwr-job-run-of-a-never-uploaded-script-fails-until-it-is-uploaded"
GROUP = "job-dependencies"
SERVICES = ["glue", "iam", "s3"]

_RUN_DEADLINE_S = 900.0
_SCRIPT = b"print('sim2real glue job ran')\n"


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:data", "dp:api")
def run(ctx) -> None:
    """CreateJob accepts a ScriptLocation that was never uploaded, and StartJobRun on it ends FAILED
    naming the missing key; once the script is uploaded the identical StartJobRun SUCCEEDS.
    """
    glue = ctx.client("glue")
    s3 = ctx.client("s3")
    tok = ctx.unique_name("sim2real-gjwr-run-")
    bucket = _make_bucket(ctx, f"{tok}-assets")
    role_arn = _make_role(ctx, f"{tok}-role", bucket)

    # Positive control: a job whose script exists runs to SUCCEEDED, which also proves the fresh
    # role is assumable and can read the bucket.
    s3.put_object(Bucket=bucket, Key="scripts/control.py", Body=_SCRIPT)
    control = _make_job(ctx, f"{tok}-control", role_arn, f"s3://{bucket}/scripts/control.py")
    control_run = _run_until_role_usable(ctx, control)
    assert control_run["JobRunState"] == "SUCCEEDED", (
        f"the control job ended {control_run['JobRunState']!r}: {control_run.get('ErrorMessage')!r}"
    )

    missing_key = "scripts/role_analyzer.py"
    job = _make_job(ctx, f"{tok}-RoleReport", role_arn, f"s3://{bucket}/{missing_key}")
    stored = glue.get_job(JobName=job)["Job"]["Command"]["ScriptLocation"]
    assert stored == f"s3://{bucket}/{missing_key}", f"the job stored ScriptLocation {stored!r}"
    absent = _error_code(lambda: s3.head_object(Bucket=bucket, Key=missing_key))
    assert absent == "404", f"HeadObject on the never-uploaded script raised {absent!r}, expected 404"

    failed = _run(ctx, job)
    assert failed["JobRunState"] == "FAILED", (
        f"a run of a job whose script was never uploaded ended {failed['JobRunState']!r}, expected FAILED"
    )
    reason = failed.get("ErrorMessage") or ""
    assert missing_key in reason, (
        f"the failed run's ErrorMessage should name the missing script {missing_key!r}, got {reason!r}"
    )

    # Restore: upload the script; the identical StartJobRun now succeeds.
    s3.put_object(Bucket=bucket, Key=missing_key, Body=_SCRIPT)
    fixed = _run(ctx, job)
    assert fixed["JobRunState"] == "SUCCEEDED", (
        f"after uploading the script the run ended {fixed['JobRunState']!r}: {fixed.get('ErrorMessage')!r}"
    )


# ===== helpers =====
_TRUST = {"Version": "2012-10-17", "Statement": [{
    "Effect": "Allow", "Principal": {"Service": "glue.amazonaws.com"}, "Action": "sts:AssumeRole"}]}
_GLUE_SERVICE_POLICY = "arn:aws:iam::aws:policy/service-role/AWSGlueServiceRole"
_TAGS = {"sim2real:managed": "true"}
_TERMINAL = ("SUCCEEDED", "FAILED", "STOPPED", "TIMEOUT", "ERROR")


def _error_code(fn) -> str:
    """The botocore Error.Code fn() raises; raises itself on unexpected SUCCESS."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    raise AssertionError("the call under test SUCCEEDED where real AWS refuses it")


def _make_bucket(ctx, name: str) -> str:
    """A tagged bucket in ctx.region, emptied and deleted on cleanup."""
    s3 = ctx.client("s3")
    # us-east-1 is the one region whose CreateBucket takes no LocationConstraint.
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=name)
    else:
        s3.create_bucket(Bucket=name, CreateBucketConfiguration={"LocationConstraint": ctx.region})

    def _drop() -> None:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=name):
            objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if objs:
                s3.delete_objects(Bucket=name, Delete={"Objects": objs})
        s3.delete_bucket(Bucket=name)

    ctx.on_cleanup(_drop)
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": k, "Value": v} for k, v in _TAGS.items()]})
    return name


def _make_role(ctx, name: str, bucket: str) -> str:
    """The Glue job role: AWSGlueServiceRole plus read and list on the check's bucket."""
    iam = ctx.client("iam")
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(_TRUST),
                          Tags=[{"Key": k, "Value": v} for k, v in _TAGS.items()])["Role"]["Arn"]
    ctx.on_cleanup(lambda: iam.delete_role(RoleName=name))
    iam.attach_role_policy(RoleName=name, PolicyArn=_GLUE_SERVICE_POLICY)
    ctx.on_cleanup(lambda: iam.detach_role_policy(RoleName=name, PolicyArn=_GLUE_SERVICE_POLICY))
    # ListBucket makes a missing key a 404 rather than a 403 for the job's own read.
    iam.put_role_policy(RoleName=name, PolicyName="script-read", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Action": "s3:GetObject", "Resource": f"arn:aws:s3:::{bucket}/*"},
            {"Effect": "Allow", "Action": "s3:ListBucket", "Resource": f"arn:aws:s3:::{bucket}"}]}))
    ctx.on_cleanup(lambda: iam.delete_role_policy(RoleName=name, PolicyName="script-read"))
    return arn


def _make_job(ctx, name: str, role_arn: str, script: str) -> str:
    """A minimal Python shell job pointing at `script`, deleted on cleanup."""
    glue = ctx.client("glue")
    glue.create_job(Name=name, Role=role_arn, MaxRetries=0, Timeout=10, MaxCapacity=0.0625,
                    Command={"Name": "pythonshell", "PythonVersion": "3.9", "ScriptLocation": script},
                    Tags=_TAGS)
    ctx.on_cleanup(lambda: glue.delete_job(JobName=name))
    return name


def _start_job_run(ctx, job: str) -> str:
    """StartJobRun, retrying while Glue has not yet freed the same job's previous run slot."""
    glue = ctx.client("glue")
    deadline = time.monotonic() + 60.0
    while True:
        try:
            return glue.start_job_run(JobName=job)["JobRunId"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ConcurrentRunsExceededException" or time.monotonic() >= deadline:
                raise
            time.sleep(5.0)


def _run(ctx, job: str) -> dict:
    """StartJobRun, then poll GetJobRun to a terminal state."""
    glue = ctx.client("glue")
    run_id = _start_job_run(ctx, job)
    left = ctx.time_left()
    deadline = time.monotonic() + (_RUN_DEADLINE_S if left is None else min(_RUN_DEADLINE_S, left))
    while True:
        jr = glue.get_job_run(JobName=job, RunId=run_id)["JobRun"]
        if jr["JobRunState"] in _TERMINAL:
            return jr
        if time.monotonic() >= deadline:
            raise AssertionError(f"job run {run_id} of {job} still {jr['JobRunState']!r} after {_RUN_DEADLINE_S}s")
        time.sleep(2.0)


def _run_until_role_usable(ctx, job: str) -> dict:
    """Run `job`, re-running while the fresh role is not yet assumable by Glue."""
    deadline = time.monotonic() + 180.0
    while True:
        jr = _run(ctx, job)
        reason = (jr.get("ErrorMessage") or "").lower()
        if jr["JobRunState"] != "FAILED" or "assume" not in reason or time.monotonic() >= deadline:
            return jr
        time.sleep(2.0)  # IAM propagation of a role created seconds ago


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
