"""batch-target-retry-strategy-overrides-the-job-definition-attempts."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-target-retry-strategy-overrides-the-job-definition-attempts"
GROUP = "batch-target"
SERVICES = ["pipes"]

_IMAGE = (
    "public.ecr.aws/amazonlinux/amazonlinux@sha256:"
    "47a249649c57ca32b2d4bd5f46149383d5852610eb2c6230e33ce9c3ab8c8459"
)
_DEFINITION_ATTEMPTS = 2
_PIPE_ATTEMPTS = 5


def _trust(service: str) -> str:
    return json.dumps({"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": {"Service": service}, "Action": "sts:AssumeRole"}]})


def _gone(undo, *missing: str):
    """Teardown that raises unless ``undo`` succeeds or answers one of ``missing``."""

    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return go


def _until(ctx, what: str, read, done, want_s: float = 180.0):
    """Poll ``read()`` until ``done(value)``; raise naming ``what`` and the last value."""
    left = ctx.time_left()
    limit = want_s if left is None else max(5.0, min(want_s, left - 20.0))
    deadline = time.monotonic() + limit
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not settle; last read {value!r}")
        time.sleep(2)


def _role(ctx, iam, label: str, service: str, statements: list[dict]) -> str:
    name = ctx.unique_name(f"sim2real-brs-{label}-")
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=_trust(service),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]

    def drop() -> None:
        _gone(lambda: iam.delete_role_policy(RoleName=name, PolicyName="inline"), "NoSuchEntity")()
        _gone(lambda: iam.delete_role(RoleName=name), "NoSuchEntity")()

    ctx.on_cleanup(drop)
    iam.put_role_policy(RoleName=name, PolicyName="inline", PolicyDocument=json.dumps(
        {"Version": "2012-10-17", "Statement": statements}))
    return arn


def _one_ce(batch, name: str) -> list[dict]:
    """The compute environment while it still lists and is not DELETED."""
    found = batch.describe_compute_environments(computeEnvironments=[name])["computeEnvironments"]
    return [c for c in found if c["status"] != "DELETED"]


def _one_queue(batch, name: str) -> list[dict]:
    """The job queue while it still lists and is not DELETED."""
    return [q for q in batch.describe_job_queues(jobQueues=[name])["jobQueues"] if q["status"] != "DELETED"]


def _retire_queue(ctx, batch, name: str) -> None:
    """Disable, then delete the job queue and wait until it no longer lists."""
    if not _one_queue(batch, name):
        return
    batch.update_job_queue(jobQueue=name, state="DISABLED")
    _until(ctx, f"queue {name} disabling", lambda: _one_queue(batch, name),
           lambda q: not q or (q[0]["state"] == "DISABLED" and q[0]["status"] == "VALID"))
    batch.delete_job_queue(jobQueue=name)
    _until(ctx, f"queue {name} deletion", lambda: _one_queue(batch, name), lambda q: not q)


def _retire_ce(ctx, batch, name: str) -> None:
    """Disable, then delete the compute environment and wait until it no longer lists."""
    if not _one_ce(batch, name):
        return
    batch.update_compute_environment(computeEnvironment=name, state="DISABLED")
    _until(ctx, f"compute environment {name} disabling", lambda: _one_ce(batch, name),
           lambda c: not c or (c[0]["state"] == "DISABLED" and c[0]["status"] in ("VALID", "INVALID")))
    batch.delete_compute_environment(computeEnvironment=name)
    _until(ctx, f"compute environment {name} deletion", lambda: _one_ce(batch, name), lambda c: not c)


def _retire_pipe(ctx, pipes, name: str) -> None:
    def probe():
        try:
            return pipes.describe_pipe(Name=name)["CurrentState"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NotFoundException":
                return None
            raise

    def try_delete(state):
        if state is None:
            return True
        if state not in ("DELETING", "CREATING", "UPDATING", "STARTING", "STOPPING"):
            _gone(lambda: pipes.delete_pipe(Name=name), "NotFoundException", "ConflictException")()
        return False

    _until(ctx, f"pipe {name} deletion", probe, try_delete, 170.0)


def _drop_task_definitions(ecs, family: str) -> None:
    """Deregister and delete the ECS task definitions Batch registered for the job definition."""
    for status in ("ACTIVE", "INACTIVE"):
        pages = ecs.get_paginator("list_task_definitions").paginate(familyPrefix=family, status=status)
        arns = [a for p in pages for a in p["taskDefinitionArns"]
                if a.rsplit("/", 1)[-1].split(":")[0] == family]
        for arn in arns:
            if status == "ACTIVE":
                ecs.deregister_task_definition(taskDefinition=arn)
        if arns:
            failures = ecs.delete_task_definitions(taskDefinitions=arns).get("failures", [])
            assert not failures, f"deleting task definitions of {family} failed: {failures!r}"


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:eventing", "dp:api", "plane:data")
def run(ctx) -> None:
    """A pipe whose Batch target sets RetryStrategy submits jobs carrying that attempt count, not the
    count its job definition declares, so the pipe's value is what governs the job's retries.

    Reference: https://docs.aws.amazon.com/eventbridge/latest/pipes-reference/API_PipeTargetBatchJobParameters.html
    """
    sqs = ctx.client("sqs")
    iam = ctx.client("iam")
    batch = ctx.client("batch")
    ecs = ctx.client("ecs")
    pipes = ctx.client("pipes")

    ecs_actions = [
        "ecs:CreateCluster", "ecs:DeleteCluster", "ecs:DescribeClusters", "ecs:ListClusters",
        "ecs:UpdateCluster", "ecs:ListContainerInstances", "ecs:DescribeContainerInstances",
        "ecs:DeregisterContainerInstance", "ecs:ListTasks", "ecs:DescribeTasks", "ecs:RunTask",
        "ecs:StartTask", "ecs:StopTask", "ecs:RegisterTaskDefinition", "ecs:DeregisterTaskDefinition",
        "ecs:DescribeTaskDefinition", "ecs:ListTaskDefinitions", "ecs:ListTaskDefinitionFamilies",
        "ecs:ListAccountSettings", "ecs:TagResource", "logs:CreateLogGroup", "logs:CreateLogStream",
        "logs:PutLogEvents", "logs:DescribeLogGroups", "iam:GetRole", "iam:GetInstanceProfile",
    ]
    service_role = _role(ctx, iam, "svc", "batch.amazonaws.com",
                         [{"Effect": "Allow", "Action": ecs_actions, "Resource": "*"}])

    jd_name = ctx.unique_name("sim2real-brs-jd-")
    ctx.on_cleanup(lambda: _drop_task_definitions(ecs, jd_name))

    # fixed-wait: IAM exposes no condition for a new role becoming assumable by Batch.
    time.sleep(10)
    ce_name = ctx.unique_name("sim2real-brs-ce-")
    ce_arn = None
    for attempt in range(10):  # the new service role may not be assumable yet
        try:
            ce_arn = batch.create_compute_environment(
                computeEnvironmentName=ce_name, type="UNMANAGED", state="ENABLED",
                serviceRole=service_role, tags={"sim2real": CHECK},
            )["computeEnvironmentArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ClientException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 16))
    ctx.on_cleanup(lambda: _retire_ce(ctx, batch, ce_name))
    ce = _until(ctx, f"compute environment {ce_name}", lambda: _one_ce(batch, ce_name),
                lambda c: bool(c) and c[0]["status"] == "VALID")
    assert ce[0]["state"] == "ENABLED", f"compute environment state is {ce[0]['state']!r}"

    queue_name = ctx.unique_name("sim2real-brs-q-")
    queue_arn = batch.create_job_queue(
        jobQueueName=queue_name, state="ENABLED", priority=1,
        computeEnvironmentOrder=[{"order": 1, "computeEnvironment": ce_arn}], tags={"sim2real": CHECK},
    )["jobQueueArn"]
    ctx.on_cleanup(lambda: _retire_queue(ctx, batch, queue_name))
    assert re.fullmatch(rf"arn:[^:]+:batch:{re.escape(ctx.region)}:{ctx.account}:job-queue/{re.escape(queue_name)}",
                        queue_arn), queue_arn
    _until(ctx, f"job queue {queue_name}", lambda: _one_queue(batch, queue_name),
           lambda q: bool(q) and q[0]["status"] == "VALID")

    jd = batch.register_job_definition(
        jobDefinitionName=jd_name, type="container",
        containerProperties={"image": _IMAGE, "command": ["true"], "resourceRequirements": [
            {"type": "VCPU", "value": "1"}, {"type": "MEMORY", "value": "512"}]},
        retryStrategy={"attempts": _DEFINITION_ATTEMPTS}, tags={"sim2real": CHECK},
    )
    jd_arn = jd["jobDefinitionArn"]
    ctx.on_cleanup(lambda: batch.deregister_job_definition(jobDefinition=jd_arn))

    src_name = ctx.unique_name("sim2real-brs-src-")
    src_url = sqs.create_queue(QueueName=src_name, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_gone(lambda: sqs.delete_queue(QueueUrl=src_url), "AWS.SimpleQueueService.NonExistentQueue"))
    src_arn = sqs.get_queue_attributes(QueueUrl=src_url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]

    pipe_role = _role(ctx, iam, "pipe", "pipes.amazonaws.com", [
        {"Effect": "Allow", "Resource": src_arn,
         "Action": ["sqs:ReceiveMessage", "sqs:DeleteMessage", "sqs:GetQueueAttributes"]},
        {"Effect": "Allow", "Action": "batch:SubmitJob",
         "Resource": [queue_arn, jd_arn.rsplit(":", 1)[0] + ":*"]},
    ])

    pipe_name = ctx.unique_name("sim2real-brs-pipe-")
    job_name = ctx.unique_name("sim2real-brs-job-")
    params = {"BatchJobParameters": {"JobDefinition": jd_arn, "JobName": job_name,
                                     "RetryStrategy": {"Attempts": _PIPE_ATTEMPTS}}}
    for attempt in range(10):  # the new pipe role may not be assumable yet
        try:
            pipes.create_pipe(Name=pipe_name, RoleArn=pipe_role, Source=src_arn, Target=queue_arn,
                              SourceParameters={"SqsQueueParameters": {"BatchSize": 1}},
                              TargetParameters=params, Tags={"sim2real": CHECK})
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 16))
    ctx.on_cleanup(lambda: _retire_pipe(ctx, pipes, pipe_name))
    _until(ctx, f"pipe {pipe_name}", lambda: pipes.describe_pipe(Name=pipe_name)["CurrentState"],
           lambda s: s == "RUNNING", 240.0)

    sqs.send_message(QueueUrl=src_url, MessageBody=json.dumps({"order": "one"}))

    def jobs_named():
        pages = batch.get_paginator("list_jobs").paginate(
            jobQueue=queue_name, filters=[{"name": "JOB_NAME", "values": [job_name]}])
        return [j["jobId"] for p in pages for j in p["jobSummaryList"]]

    job_ids = _until(ctx, f"a job named {job_name}", jobs_named, bool, 240.0)
    for jid in job_ids:
        ctx.on_cleanup(lambda j=jid: batch.terminate_job(jobId=j, reason="check teardown"))
    jobs = batch.describe_jobs(jobs=job_ids)["jobs"]
    assert jobs and all(j["jobDefinition"] == jd_arn for j in jobs), (
        f"submitted jobs reference definitions {[j.get('jobDefinition') for j in jobs]!r}"
    )
    got = [j.get("retryStrategy", {}).get("attempts") for j in jobs]
    assert got == [_PIPE_ATTEMPTS] * len(jobs), (
        f"jobs the pipe submitted carry attempts {got!r}; the pipe set {_PIPE_ATTEMPTS}, "
        f"the job definition {_DEFINITION_ATTEMPTS}"
    )
    defs = batch.describe_job_definitions(jobDefinitions=[jd_arn])["jobDefinitions"]
    assert defs[0]["retryStrategy"]["attempts"] == _DEFINITION_ATTEMPTS, (
        f"the job definition itself now reads {defs[0].get('retryStrategy')!r}"
    )

    # In-band teardown, so the slow Batch deletes run inside the check's own budget.
    _retire_pipe(ctx, pipes, pipe_name)
    for jid in job_ids:
        batch.terminate_job(jobId=jid, reason="check teardown")
    _retire_queue(ctx, batch, queue_name)
    _retire_ce(ctx, batch, ce_name)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
