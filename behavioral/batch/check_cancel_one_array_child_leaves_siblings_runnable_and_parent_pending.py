"""cancel-one-array-child-leaves-siblings-runnable-and-parent-pending."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cancel-one-array-child-leaves-siblings-runnable-and-parent-pending"
GROUP = "array-jobs"
SERVICES = ["batch"]

_LABEL = {"sim2real": CHECK}
_BATCH_TRUST = {
    "Version": "2012-10-17",
    "Statement": [
        {"Effect": "Allow", "Principal": {"Service": "batch.amazonaws.com"}, "Action": "sts:AssumeRole"}
    ],
}
# What Batch does for an UNMANAGED environment: keep its ECS cluster and check log and network state.
_BATCH_PERMISSIONS = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Action": ["ecs:*", "logs:DescribeLogGroups", "logs:CreateLogGroup", "ec2:Describe*"],
            "Resource": "*",
        }
    ],
}


def _unless_missing(undo):
    """A cleanup for an IAM delete that tolerates only NoSuchEntity."""

    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise

    return go


def _until(read, ok, label: str, budget_s: float = 240.0):
    """Return the first ``read()`` value ``ok`` accepts; raise with the last value on timeout."""
    stop = time.monotonic() + budget_s
    while True:
        seen = read()
        if ok(seen):
            return seen
        if time.monotonic() > stop:
            raise AssertionError(f"waited {budget_s:.0f}s for {label}; last read {seen!r}")
        time.sleep(2)


def _job_states(batch, ids: list) -> dict:
    """``{jobId: status}`` from one DescribeJobs read of ``ids``."""
    return {j["jobId"]: j["status"] for j in batch.describe_jobs(jobs=ids)["jobs"]}


def _parent(batch, job_id: str) -> tuple:
    """``(status, {child status: count})`` of the parent from one DescribeJobs read, zero counts dropped."""
    job = batch.describe_jobs(jobs=[job_id])["jobs"][0]
    counts = job["arrayProperties"].get("statusSummary", {})
    return job["status"], {k: v for k, v in counts.items() if v}


def _role(ctx, iam) -> str:
    role = ctx.unique_name("sim2real-batch-role-")
    arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(_BATCH_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_unless_missing(lambda: iam.delete_role(RoleName=role)))
    iam.put_role_policy(RoleName=role, PolicyName="unmanaged-ce", PolicyDocument=json.dumps(_BATCH_PERMISSIONS))
    ctx.on_cleanup(_unless_missing(lambda: iam.delete_role_policy(RoleName=role, PolicyName="unmanaged-ce")))
    return arn


def _environment(ctx, batch, role_arn: str) -> str:
    """An UNMANAGED compute environment: jobs reach RUNNABLE and stay there, nothing is launched."""
    name = ctx.unique_name("sim2real-batch-uce-")
    for n in range(10):
        try:
            batch.create_compute_environment(
                computeEnvironmentName=name, type="UNMANAGED", serviceRole=role_arn, tags=_LABEL
            )
            break
        except ClientError as exc:
            # A just-created role can take a few seconds before Batch may assume it.
            if exc.response["Error"]["Code"] != "ClientException" or n == 9:
                raise
            time.sleep(min(2 ** n, 15))

    def remove() -> None:
        batch.update_compute_environment(computeEnvironment=name, state="DISABLED")
        _until(
            lambda: batch.describe_compute_environments(computeEnvironments=[name])["computeEnvironments"][0],
            lambda c: c["state"] == "DISABLED" and c["status"] in ("VALID", "INVALID"),
            "the environment to disable",
        )
        batch.delete_compute_environment(computeEnvironment=name)
        _until(
            lambda: batch.describe_compute_environments(computeEnvironments=[name])["computeEnvironments"],
            lambda found: not found or found[0]["status"] == "DELETED",
            "the environment to be deleted",
        )

    ctx.on_cleanup(remove)
    env = _until(
        lambda: batch.describe_compute_environments(computeEnvironments=[name])["computeEnvironments"][0],
        lambda c: c["status"] in ("VALID", "INVALID"),
        "the environment to settle",
    )
    assert env["status"] == "VALID", f"environment is {env['status']!r}: {env.get('statusReason')!r}"
    return name


def _queue(ctx, batch, environment: str) -> str:
    name = ctx.unique_name("sim2real-batch-q-")
    batch.create_job_queue(
        jobQueueName=name,
        priority=5,
        computeEnvironmentOrder=[{"order": 1, "computeEnvironment": environment}],
        tags=_LABEL,
    )

    def remove() -> None:
        batch.update_job_queue(jobQueue=name, state="DISABLED")
        _until(
            lambda: batch.describe_job_queues(jobQueues=[name])["jobQueues"][0],
            lambda q: q["state"] == "DISABLED" and q["status"] in ("VALID", "INVALID"),
            "the queue to disable",
        )
        batch.delete_job_queue(jobQueue=name)
        _until(
            lambda: batch.describe_job_queues(jobQueues=[name])["jobQueues"],
            lambda found: not found or found[0]["status"] == "DELETED",
            "the queue to be deleted",
        )

    ctx.on_cleanup(remove)
    q = _until(
        lambda: batch.describe_job_queues(jobQueues=[name])["jobQueues"][0],
        lambda q: q["status"] in ("VALID", "INVALID"),
        "the queue to settle",
    )
    assert q["status"] == "VALID", f"queue is {q['status']!r}: {q.get('statusReason')!r}"
    return name


@tags("axis:happy-path", "cap:c4", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Cancelling one child of an array job fails that child alone: its siblings stay RUNNABLE and the
    parent stays PENDING, still PENDING with one child left, and turns FAILED once the last one ends.

    Reference: https://docs.aws.amazon.com/batch/latest/userguide/array_jobs.html
    """
    batch = ctx.client("batch")
    iam = ctx.client("iam")

    queue = _queue(ctx, batch, _environment(ctx, batch, _role(ctx, iam)))
    definition = batch.register_job_definition(
        jobDefinitionName=ctx.unique_name("sim2real-batch-def-"),
        type="container",
        containerProperties={
            "image": "public.ecr.aws/amazonlinux/amazonlinux:2023",
            "command": ["echo", "child"],
            "resourceRequirements": [{"type": "VCPU", "value": "1"}, {"type": "MEMORY", "value": "1024"}],
        },
        tags=_LABEL,
    )["jobDefinitionArn"]
    ctx.on_cleanup(lambda: batch.deregister_job_definition(jobDefinition=definition))

    parent = batch.submit_job(
        jobName=ctx.unique_name("sim2real-trio-"),
        jobQueue=queue,
        jobDefinition=definition,
        arrayProperties={"size": 3},
        tags=_LABEL,
    )["jobId"]
    ctx.on_cleanup(lambda: batch.terminate_job(jobId=parent, reason="array job teardown"))
    kids = [f"{parent}:{i}" for i in range(3)]

    _until(
        lambda: _job_states(batch, kids),
        lambda s: s == {k: "RUNNABLE" for k in kids},
        "all three children to be RUNNABLE",
    )

    reason = "cancel one child"
    batch.cancel_job(jobId=kids[1], reason=reason)
    after_one = _until(
        lambda: _job_states(batch, kids),
        lambda s: s.get(kids[1]) == "FAILED",
        "the cancelled child to fail",
    )
    assert after_one == {kids[0]: "RUNNABLE", kids[1]: "FAILED", kids[2]: "RUNNABLE"}, (
        f"after cancelling child 1 the children read {after_one!r}; only child 1 may fail"
    )
    cancelled = batch.describe_jobs(jobs=[kids[1]])["jobs"][0]
    assert cancelled.get("statusReason") == reason, (
        f"the cancelled child's statusReason is {cancelled.get('statusReason')!r}, expected {reason!r}"
    )

    # The parent's status is read in the same response whose summary shows the children settled.
    status, summary = _until(
        lambda: _parent(batch, parent),
        lambda p: p[1] == {"FAILED": 1, "RUNNABLE": 2},
        "the parent's summary to count one FAILED and two RUNNABLE children",
    )
    assert status == "PENDING", f"the parent is {status!r} while two children are RUNNABLE: {summary!r}"

    batch.cancel_job(jobId=kids[0], reason=reason)
    status, summary = _until(
        lambda: _parent(batch, parent),
        lambda p: p[1] == {"FAILED": 2, "RUNNABLE": 1},
        "the parent's summary to count two FAILED and one RUNNABLE child",
    )
    assert status == "PENDING", f"the parent is {status!r} while one child is RUNNABLE: {summary!r}"
    assert _job_states(batch, kids) == {kids[0]: "FAILED", kids[1]: "FAILED", kids[2]: "RUNNABLE"}, (
        f"after cancelling child 0 the children read {_job_states(batch, kids)!r}; child 2 must stay RUNNABLE"
    )

    batch.cancel_job(jobId=kids[2], reason=reason)
    final = _until(
        lambda: batch.describe_jobs(jobs=[parent])["jobs"][0],
        lambda p: p["status"] in ("SUCCEEDED", "FAILED"),
        "the parent to reach a terminal status",
    )
    assert final["status"] == "FAILED", f"the parent ended {final['status']!r}, expected FAILED"
    assert _job_states(batch, kids) == {k: "FAILED" for k in kids}, (
        f"children ended {_job_states(batch, kids)!r}, expected all FAILED"
    )

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
