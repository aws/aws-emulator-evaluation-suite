"""submit-job-revision-wildcard-policy-allows-every-revision."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "submit-job-revision-wildcard-policy-allows-every-revision"
GROUP = "submit-permissions"
SERVICES = ["batch", "iam"]

_IMAGE = (
    "public.ecr.aws/amazonlinux/amazonlinux@sha256:"
    "1c4790c50f55b2e7b1640de5c0f064f76065d52f81182763b54f968853fc34a3"
)
_TAG = {"sim2real": CHECK}
# SubmitJob answers with a job ID in UUID form.
_JOB_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_SESSION = "jd-wildcard"
# Batch builds the ECS cluster behind an unmanaged environment with this role.
_ENV_ACTIONS = [
    "ecs:CreateCluster",
    "ecs:DeleteCluster",
    "ecs:UpdateCluster",
    "ecs:TagResource",
    "ecs:Describe*",
    "ecs:List*",
    "ec2:Describe*",
    "autoscaling:Describe*",
    "logs:CreateLogGroup",
    "logs:DescribeLogGroups",
    "iam:GetRole",
    "iam:GetInstanceProfile",
]


def _teardown(undo, *not_found):
    """Run undo(); only the resource's own not-found codes count as already gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _until(ctx, read, done, what, cap=240.0):
    """Poll read() until done(value); raise naming the last value on timeout."""
    left = ctx.time_left()
    cap = cap if left is None else max(5.0, min(cap, left - 30.0))
    deadline = time.monotonic() + cap
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"timed out waiting for {what}; last read {value!r}")
        time.sleep(2)


def _environment(batch, name):
    found = batch.describe_compute_environments(computeEnvironments=[name])["computeEnvironments"]
    return found[0] if found else None


def _queue(batch, name):
    found = batch.describe_job_queues(jobQueues=[name])["jobQueues"]
    return found[0] if found else None


def _drop_queue(ctx, batch, name):
    """Disable, delete and wait until the queue is gone."""
    q = _queue(batch, name)
    if q is None or q["status"] == "DELETED":
        return
    if q["state"] == "ENABLED":
        batch.update_job_queue(jobQueue=name, state="DISABLED")
    _until(ctx, lambda: _queue(batch, name), lambda v: v is None or v["status"] != "UPDATING", "queue settled", 120)
    batch.delete_job_queue(jobQueue=name)
    _until(ctx, lambda: _queue(batch, name), lambda v: v is None or v["status"] == "DELETED", "queue deleted", 180)


def _drop_environment(ctx, batch, name):
    """Disable, delete and wait until the compute environment is gone."""
    env = _environment(batch, name)
    if env is None or env["status"] == "DELETED":
        return
    if env["state"] == "ENABLED":
        batch.update_compute_environment(computeEnvironment=name, state="DISABLED")
    _until(ctx, lambda: _environment(batch, name), lambda v: v is None or v["status"] != "UPDATING", "environment settled", 120)
    batch.delete_compute_environment(computeEnvironment=name)
    _until(ctx, lambda: _environment(batch, name), lambda v: v is None or v["status"] == "DELETED", "environment deleted", 240)


def _role(ctx, iam, prefix, principal, policy):
    """A role of this run with one inline policy; both are deleted at the end."""
    name = ctx.unique_name(prefix)
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": principal, "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="inline", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(
        _teardown(lambda n=name: iam.delete_role_policy(RoleName=n, PolicyName="inline"), "NoSuchEntity")
    )
    return name, arn


def _queue_on_unmanaged_environment(ctx, batch, iam):
    """An enabled queue on an enabled unmanaged environment: submitted jobs wait in RUNNABLE."""
    _, service_role = _role(
        ctx,
        iam,
        "sim2real-xsvc-batchsvc-",
        {"Service": "batch.amazonaws.com"},
        {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": _ENV_ACTIONS, "Resource": "*"}]},
    )
    env_name = ctx.unique_name("sim2real-xsvc-ce-")
    for attempt in range(8):
        try:
            batch.create_compute_environment(
                computeEnvironmentName=env_name,
                type="UNMANAGED",
                state="ENABLED",
                serviceRole=service_role,
                tags=_TAG,
            )
            break
        except ClientError as exc:
            # A new service role is refused until Batch can assume it.
            if exc.response["Error"]["Code"] != "ClientException" or "role" not in str(exc).lower() or attempt == 7:
                raise
            time.sleep(min(2 * 2**attempt, 20))
    ctx.on_cleanup(lambda: _drop_environment(ctx, batch, env_name))
    env = _until(
        ctx, lambda: _environment(batch, env_name), lambda v: v and v["status"] in ("VALID", "INVALID"), "environment ready"
    )
    assert env["status"] == "VALID", f"unmanaged environment did not become VALID: {env!r}"

    queue_name = ctx.unique_name("sim2real-xsvc-jq-")
    queue_arn = batch.create_job_queue(
        jobQueueName=queue_name,
        state="ENABLED",
        priority=1,
        computeEnvironmentOrder=[{"order": 1, "computeEnvironment": env["computeEnvironmentArn"]}],
        tags=_TAG,
    )["jobQueueArn"]
    ctx.on_cleanup(lambda: _drop_queue(ctx, batch, queue_name))
    queue = _until(
        ctx, lambda: _queue(batch, queue_name), lambda v: v and v["status"] in ("VALID", "INVALID"), "queue ready"
    )
    assert queue["status"] == "VALID", f"job queue did not become VALID: {queue!r}"
    return queue_name, queue_arn


def _definition(ctx, batch, partition, name):
    """Register one more revision of definition `name`; it is deregistered at the end."""
    out = batch.register_job_definition(
        jobDefinitionName=name,
        type="container",
        containerProperties={
            "image": _IMAGE,
            "command": ["true"],
            "resourceRequirements": [{"type": "VCPU", "value": "1"}, {"type": "MEMORY", "value": "512"}],
        },
        tags=_TAG,
    )
    ctx.on_cleanup(lambda a=out["jobDefinitionArn"]: batch.deregister_job_definition(jobDefinition=a))
    assert out["jobDefinitionName"] == name and isinstance(out["revision"], int), f"registration answered {out!r}"
    expected = f"arn:{partition}:batch:{ctx.region}:{ctx.account}:job-definition/{name}:{out['revision']}"
    assert out["jobDefinitionArn"] == expected, f"job definition ARN {out['jobDefinitionArn']!r}, expected {expected!r}"
    return out


def _submit(ctx, caller, batch, queue_name, definition):
    """('ok', jobId) for an accepted submission, whose job is terminated at the end, else (code, message)."""
    job_name = ctx.unique_name("sim2real-xsvc-job-")
    try:
        job_id = caller.submit_job(jobName=job_name, jobQueue=queue_name, jobDefinition=definition)["jobId"]
    except ClientError as exc:
        return job_name, (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    ctx.on_cleanup(lambda j=job_id: batch.terminate_job(jobId=j, reason="check finished"))
    assert _JOB_ID.fullmatch(job_id), f"job ID has an unexpected form: {job_id!r}"
    return job_name, ("ok", job_id)


def _submit_granted(ctx, caller, batch, queue_name, definition):
    """(jobName, jobId) of a granted submission, retried only while a new inline policy propagates."""
    for attempt in range(10):
        job_name = ctx.unique_name("sim2real-xsvc-job-")
        try:
            job_id = caller.submit_job(jobName=job_name, jobQueue=queue_name, jobDefinition=definition)["jobId"]
            ctx.on_cleanup(lambda j=job_id: batch.terminate_job(jobId=j, reason="check finished"))
            assert _JOB_ID.fullmatch(job_id), f"job ID has an unexpected form: {job_id!r}"
            return job_name, job_id
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
        time.sleep(min(2 * 2**attempt, 20))
    raise AssertionError("unreachable")


@tags("axis:happy-path", "cap:c7", "concern:negative-classes", "plane:data", "dp:api")
def run(ctx) -> None:
    """A SubmitJob grant on job-definition/<name>:* admits every revision of that definition, while a
    definition whose name only starts with <name> stays denied.

    Reference: https://docs.aws.amazon.com/batch/latest/userguide/iam-example-restrict-job-submission.html
    """
    batch = ctx.client("batch")
    iam = ctx.client("iam")
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]
    queue_name, queue_arn = _queue_on_unmanaged_environment(ctx, batch, iam)
    assert re.fullmatch(
        rf"arn:{partition}:batch:{re.escape(ctx.region)}:{ctx.account}:job-queue/{re.escape(queue_name)}", queue_arn
    ), f"job queue ARN has an unexpected form: {queue_arn!r}"

    name = ctx.unique_name("sim2real-xsvc-jd-")
    longer = f"{name}-b"
    first = _definition(ctx, batch, partition, name)
    second = _definition(ctx, batch, partition, name)
    other = _definition(ctx, batch, partition, longer)
    assert second["revision"] == first["revision"] + 1, f"revisions were {first['revision']!r}, {second['revision']!r}"

    base = f"arn:{partition}:batch:{ctx.region}:{ctx.account}:job-definition"
    grant = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "batch:SubmitJob", "Resource": [f"{base}/{name}:*", queue_arn]}
        ],
    }
    role_name, role_arn = _role(ctx, iam, "sim2real-xsvc-submit-", {"AWS": f"arn:{partition}:iam::{ctx.account}:root"}, grant)
    sts = ctx.client("sts")
    for attempt in range(10):
        try:
            c = sts.assume_role(RoleArn=role_arn, RoleSessionName=_SESSION)["Credentials"]
            break
        except ClientError as exc:
            # A new role is not assumable until it propagates.
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
            time.sleep(min(2 * 2**attempt, 20))
    creds = {
        "aws_access_key_id": c["AccessKeyId"],
        "aws_secret_access_key": c["SecretAccessKey"],
        "aws_session_token": c["SessionToken"],
    }
    caller = ctx.client("batch", creds=creds)
    session = f"arn:{partition}:sts::{ctx.account}:assumed-role/{role_name}/{_SESSION}"

    jobs = {}
    for out in (first, second):
        ref = f"{name}:{out['revision']}"
        job_name, job_id = _submit_granted(ctx, caller, batch, queue_name, ref)
        jobs[job_id] = (job_name, out["jobDefinitionArn"])

    other_name, got = _submit(ctx, caller, batch, queue_name, f"{longer}:{other['revision']}")
    expected = (
        f"User: {session} is not authorized to perform: batch:SubmitJob on resource: {other['jobDefinitionArn']} "
        "because no identity-based policy allows the batch:SubmitJob action"
    )
    assert got == ("AccessDeniedException", expected), (
        f"a definition outside the granted name must be denied; got {got!r}"
    )

    described = _until(
        ctx,
        lambda: {j["jobId"]: j for j in batch.describe_jobs(jobs=sorted(jobs))["jobs"]},
        lambda v: sorted(v) == sorted(jobs),
        "both granted jobs described",
        120,
    )
    for job_id, (job_name, definition_arn) in jobs.items():
        job = described[job_id]
        assert (job["jobName"], job["jobDefinition"], job["jobQueue"]) == (job_name, definition_arn, queue_arn), (
            f"job {job_name!r} records {job['jobName']!r}, {job['jobDefinition']!r}, {job['jobQueue']!r}"
        )

    def listed(job_name):
        page = batch.list_jobs(jobQueue=queue_name, filters=[{"name": "JOB_NAME", "values": [job_name]}])
        return [j["jobName"] for j in page["jobSummaryList"]]

    for job_name, _ in jobs.values():
        _until(ctx, lambda n=job_name: listed(n), lambda v, n=job_name: v == [n], f"job {job_name} listed", 120)
    assert listed(other_name) == [], f"the denied submission must leave no job; listed {listed(other_name)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
