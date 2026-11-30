"""glue-deleted-job-drops-its-run-history-and-refuses-new-runs."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "glue-deleted-job-drops-its-run-history-and-refuses-new-runs"
GROUP = "glue-job-run-history"
SERVICES = ["glue", "iam", "s3"]

_PS_SCRIPT = "print('ok')\n"


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """After DeleteJob on a job that has run, GetJobRuns and StartJobRun on its name are refused
    EntityNotFoundException, and a job re-created under the name starts with an empty run history;
    a redeployed job must not inherit the runs of the one it replaced.
    """
    glue = ctx.client("glue")
    bucket = _bucket(ctx)
    ctx.client("s3").put_object(Bucket=bucket, Key="scripts/ps.py", Body=_PS_SCRIPT.encode())
    role = _role(ctx)
    job = ctx.unique_name("sim2real-gluedel-")
    definition = {
        "Name": job, "Role": role, "MaxCapacity": 0.0625, "Timeout": 5, "MaxRetries": 0,
        "Command": {"Name": "pythonshell", "PythonVersion": "3.9",
                    "ScriptLocation": f"s3://{bucket}/scripts/ps.py"},
        "Tags": {"sim2real": CHECK},
    }
    glue.create_job(**definition)
    ctx.on_cleanup(_teardown(lambda: glue.delete_job(JobName=job), "EntityNotFoundException"))

    done = _run(ctx, job, {})
    assert done["JobRunState"] == "SUCCEEDED", f"the control run ended {done['JobRunState']!r}"
    listed = [r["Id"] for r in glue.get_job_runs(JobName=job)["JobRuns"]]
    assert done["Id"] in listed, f"the finished run is missing from GetJobRuns ({len(listed)} runs)"

    assert glue.delete_job(JobName=job)["JobName"] == job, "DeleteJob did not return the job name"
    got = _error(lambda: glue.get_job(JobName=job))
    assert got == ("EntityNotFoundException", "Job not found."), f"GetJob after delete: {got!r}"
    got = _error(lambda: glue.get_job_runs(JobName=job))
    assert got == ("EntityNotFoundException", "Job not found."), f"GetJobRuns after delete: {got!r}"
    want = ("EntityNotFoundException", "Failed to start job run due to missing metadata.")
    got = _error(lambda: glue.start_job_run(JobName=job))
    assert got == want, f"StartJobRun on the deleted job returned {got!r}, expected {want!r}"

    assert glue.create_job(**definition)["Name"] == job, "re-creating the job under its name failed"
    history = glue.get_job_runs(JobName=job)["JobRuns"]
    assert history == [], f"the re-created job inherits {len(history)} run(s) of the deleted one"


#: A run's start-to-terminal time plus a cold account's tail; declaring it lifts the check budget.
_JOB_RUN_DEADLINE_S = 900.0
_TERMINAL = ("SUCCEEDED", "FAILED", "STOPPED", "TIMEOUT", "ERROR")
#: The run-level refusal a not-yet-assumable role produces (see _run). Matched only to RETRY.
_ROLE_NOT_READY = "should be given assume role permissions"


def _teardown(undo, *not_found: str):
    """A cleanup running undo() where a failed delete raises; only not_found codes mean gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _error(fn) -> tuple:
    """(code, message) of the refusal fn() raises; an unexpected success raises."""
    try:
        fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")
    raise AssertionError("the call succeeded where AWS refuses it")


def _poll(probe, predicate, *, timeout_s=60.0, interval_s=2.0, description="condition"):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _bucket(ctx) -> str:
    s3 = ctx.client("s3")
    name = ctx.unique_name("sim2real-gluedel-")
    # us-east-1 is named only because S3 refuses a LocationConstraint for that one region.
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=name)
    else:
        s3.create_bucket(Bucket=name, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete_bucket(s3, name), "NoSuchBucket"))
    return name


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
        if objs:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": objs})
    s3.delete_bucket(Bucket=bucket)


def _role(ctx) -> str:
    """A Glue-trusted role of the check's own that may read the script bucket."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-gluedel-")
    arn = iam.create_role(RoleName=name, Tags=[{"Key": "sim2real", "Value": CHECK}],
                          AssumeRolePolicyDocument=json.dumps({
                              "Version": "2012-10-17",
                              "Statement": [{"Effect": "Allow",
                                             "Principal": {"Service": "glue.amazonaws.com"},
                                             "Action": "sts:AssumeRole"}]}))["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _delete_role(iam, name), "NoSuchEntity"))
    for policy in ("service-role/AWSGlueServiceRole", "AmazonS3FullAccess"):
        iam.attach_role_policy(RoleName=name, PolicyArn=f"arn:aws:iam::aws:policy/{policy}")
    return arn


def _delete_role(iam, name: str) -> None:
    for p in iam.list_attached_role_policies(RoleName=name)["AttachedPolicies"]:
        iam.detach_role_policy(RoleName=name, PolicyArn=p["PolicyArn"])
    iam.delete_role(RoleName=name)


def _register_run(ctx, glue, job: str, run_id: str) -> None:
    """Stop the run (a no-op for a finished one) and delete its log streams on cleanup."""
    ctx.on_cleanup(lambda: _delete_run_logs(ctx, run_id))
    ctx.on_cleanup(_teardown(lambda: glue.batch_stop_job_run(JobName=job, JobRunIds=[run_id]),
                             "EntityNotFoundException"))


def _run(ctx, job: str, arguments: dict) -> dict:
    """Start one run and poll it to a terminal state. A role created seconds ago is not yet
    assumable by Glue and the run ends FAILED saying so; only that run is discarded and re-run."""
    glue = ctx.client("glue")
    deadline = time.monotonic() + _JOB_RUN_DEADLINE_S
    while True:
        try:
            run_id = glue.start_job_run(JobName=job, Arguments=arguments)["JobRunId"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ConcurrentRunsExceededException" \
                    or time.monotonic() > deadline:
                raise
            time.sleep(5)
            continue
        _register_run(ctx, glue, job, run_id)
        final = _poll(lambda r=run_id: glue.get_job_run(JobName=job, RunId=r)["JobRun"],
                      lambda r: r["JobRunState"] in _TERMINAL,
                      timeout_s=max(deadline - time.monotonic(), 60.0), interval_s=5.0,
                      description=f"run {run_id} reached a terminal state")
        if final["JobRunState"] == "FAILED" and _ROLE_NOT_READY in (final.get("ErrorMessage") or "") \
                and time.monotonic() < deadline:
            continue
        return final


def _delete_run_logs(ctx, run_id: str) -> None:
    """Delete this run's streams from the shared /aws-glue/* groups; the groups are not ours."""
    logs = ctx.client("logs")
    for group in logs.describe_log_groups(logGroupNamePrefix="/aws-glue/")["logGroups"]:
        gname = group["logGroupName"]
        for page in logs.get_paginator("describe_log_streams").paginate(
                logGroupName=gname, logStreamNamePrefix=run_id):
            for stream in page.get("logStreams") or []:
                _teardown(lambda g=gname, s=stream["logStreamName"]: logs.delete_log_stream(
                    logGroupName=g, logStreamName=s), "ResourceNotFoundException")()


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
