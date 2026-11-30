"""start-job-run-task-refused-above-caller-usage-profile-timeout."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-job-run-task-refused-above-caller-usage-profile-timeout"
GROUP = "usage-profile-enforcement"
SERVICES = ["glue", "iam", "stepfunctions"]

_PROFILE_MAX_MINUTES = 10
_SCRIPT = b"print('usage profile run')\n"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _drop_role(iam, role: str) -> None:
    for policy in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=policy)
    iam.delete_role(RoleName=role)


def _service_role(ctx, iam, service: str, policy: dict, tags_: list) -> str:
    name = ctx.unique_name("sim2real-xsvc-gup-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": service}, "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust), Tags=tags_
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _drop_role(iam, name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="access", PolicyDocument=json.dumps(policy))
    return arn


def _empty_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        for item in page.get("Versions", []) + page.get("DeleteMarkers", []):
            s3.delete_object(Bucket=bucket, Key=item["Key"], VersionId=item["VersionId"])
    s3.delete_bucket(Bucket=bucket)


def _delete_job_after_runs(glue, job: str) -> None:
    """Wait until no run of ``job`` is active, then delete it, so no run loses its job."""
    deadline = time.monotonic() + 45
    while True:
        runs = glue.get_job_runs(JobName=job)["JobRuns"]
        active = [r["Id"] for r in runs if r["JobRunState"] in ("STARTING", "RUNNING", "STOPPING", "WAITING")]
        if not active:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"job runs still active after 45s: {active!r}")
        time.sleep(2)
    glue.delete_job(JobName=job)


def _finish(sfn, execution: str, budget_s: float) -> dict:
    deadline = time.monotonic() + budget_s
    while True:
        desc = sfn.describe_execution(executionArn=execution)
        if desc["status"] != "RUNNING":
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"execution still RUNNING after {budget_s:.0f}s")
        time.sleep(2)


def _propagating(desc: dict) -> bool:
    """Whether a failed execution was refused only because its new role has not propagated yet."""
    if desc.get("error") == "Glue.AccessDeniedException":
        return True
    return desc.get("error") == "States.TaskFailed" and (desc.get("cause") or "").startswith(
        "The principal states.amazonaws.com is not authorized to assume the provided role."
    )


def _start(sfn, machine: str, timeout_minutes: int) -> dict:
    execution = sfn.start_execution(
        stateMachineArn=machine, input=json.dumps({"timeout": timeout_minutes})
    )["executionArn"]
    return _finish(sfn, execution, 120)


def _budget_s(ctx, cap_s: float, reserve_s: float) -> float:
    """A wait's timeout: ``cap_s``, cut to time left less ``reserve_s``, never under half of it."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, max(left - reserve_s, left / 2)))


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A Step Functions glue:startJobRun task is held to its execution role's usage profile: a Timeout
    above the profile maximum fails the task and starts no run, while one within it runs the job.

    Reference: https://docs.aws.amazon.com/glue/latest/dg/start-usage-profiles-jobs.html
    """
    glue = ctx.client("glue")
    iam = ctx.client("iam")
    s3 = ctx.client("s3")
    sfn = ctx.client("stepfunctions")
    sim_tag = {"Key": "sim2real", "Value": CHECK}

    bucket = ctx.unique_name("sim2real-xsvc-gup-")
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_teardown(lambda: _empty_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [sim_tag]})
    s3.put_object(Bucket=bucket, Key="job.py", Body=_SCRIPT)

    job_role = _service_role(ctx, iam, "glue.amazonaws.com", {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "s3:GetObject",
                       "Resource": f"arn:aws:s3:::{bucket}/job.py"}],
    }, [sim_tag])

    profile = ctx.unique_name("sim2real-xsvc-gup-")
    glue.create_usage_profile(
        Name=profile,
        Configuration={"JobConfiguration": {"timeout": {
            "DefaultValue": "5", "MinValue": "1", "MaxValue": str(_PROFILE_MAX_MINUTES),
        }}},
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_teardown(lambda: glue.delete_usage_profile(Name=profile), "EntityNotFoundException"))

    job = ctx.unique_name("sim2real-xsvc-gup-")
    glue.create_job(
        Name=job, Role=job_role, GlueVersion="3.0", MaxCapacity=0.0625, Timeout=5,
        Command={"Name": "pythonshell", "PythonVersion": "3.9",
                 "ScriptLocation": f"s3://{bucket}/job.py"},
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_teardown(lambda: _delete_job_after_runs(glue, job), "EntityNotFoundException"))

    job_arn = f"arn:aws:glue:{ctx.region}:{ctx.account}:job/{job}"
    exec_role = _service_role(ctx, iam, "states.amazonaws.com", {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": ["glue:StartJobRun", "glue:GetJobRun"], "Resource": job_arn},
            {"Effect": "Allow", "Action": "glue:GetUsageProfile",
             "Resource": f"arn:aws:glue:{ctx.region}:{ctx.account}:usageProfile/{profile}"},
        ],
    }, [sim_tag, {"Key": "glue:UsageProfile", "Value": profile}])

    definition = {
        "StartAt": "Run",
        "States": {"Run": {
            "Type": "Task",
            "Resource": "arn:aws:states:::glue:startJobRun",
            "Parameters": {"JobName": job, "Timeout.$": "$.timeout"},
            "End": True,
        }},
    }
    machine = None
    for attempt in range(10):
        try:
            machine = sfn.create_state_machine(
                name=ctx.unique_name("sim2real-xsvc-gup-"), definition=json.dumps(definition),
                roleArn=exec_role, tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
            break
        except ClientError as exc:
            # Step Functions cannot assume a just-created role until IAM propagates it.
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 20))
    ctx.on_cleanup(_teardown(lambda: sfn.delete_state_machine(stateMachineArn=machine),
                             "StateMachineDoesNotExist"))

    # Positive control: a Timeout inside the profile range starts a run that completes.
    for attempt in range(10):
        allowed = _start(sfn, machine, _PROFILE_MAX_MINUTES)
        # Only the refusals of a still-propagating execution role are retried: neither starts a run.
        if not _propagating(allowed) or attempt == 9:
            break
        time.sleep(min(2 ** attempt, 20))
    assert allowed["status"] == "SUCCEEDED", (
        f"a Timeout of {_PROFILE_MAX_MINUTES} min ended {allowed['status']!r}: "
        f"{allowed.get('error')!r} {allowed.get('cause')!r}"
    )
    run_id = json.loads(allowed["output"])["JobRunId"]
    timeout_s = _budget_s(ctx, 600.0, 60.0)
    deadline = time.monotonic() + timeout_s
    while True:
        job_run = glue.get_job_run(JobName=job, RunId=run_id)["JobRun"]
        if job_run["JobRunState"] in ("SUCCEEDED", "FAILED", "STOPPED", "TIMEOUT", "ERROR"):
            break
        expired = time.monotonic() >= deadline
        if expired and timeout_s < 600.0:
            raise TimeoutError(
                f"job run still {job_run['JobRunState']!r}: the run budget ended first; not graded"
            )
        assert not expired, f"job run still {job_run['JobRunState']!r} at its deadline"
        time.sleep(2)
    assert job_run["JobRunState"] == "SUCCEEDED", f"the permitted run ended {job_run['JobRunState']!r}"
    assert job_run["Timeout"] == _PROFILE_MAX_MINUTES, f"the run's Timeout was {job_run['Timeout']!r}"

    before = {r["Id"] for r in glue.get_job_runs(JobName=job)["JobRuns"]}
    assert run_id in before, f"GetJobRuns does not list the permitted run: {sorted(before)!r}"
    refused = _start(sfn, machine, _PROFILE_MAX_MINUTES + 1)
    # The cause is Glue's message followed by the SDK's request-scoped " (Service: ...)" suffix.
    message = (refused.get("cause") or "").split(" (Service: ", 1)[0]
    got = (refused["status"], refused.get("error"), message)
    want = (
        "FAILED",
        "Glue.InvalidInputException",
        f"Provided timeout is not within the range [1,{_PROFILE_MAX_MINUTES}] in {profile} profile.",
    )
    assert got == want, f"a Timeout one minute above the profile maximum gave {got!r}, expected {want!r}"
    after = {r["Id"] for r in glue.get_job_runs(JobName=job)["JobRuns"]}
    assert after == before, f"the refused task started runs {sorted(after - before)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
