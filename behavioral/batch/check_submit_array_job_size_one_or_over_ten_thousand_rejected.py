"""submit-array-job-size-one-or-over-ten-thousand-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "submit-array-job-size-one-or-over-ten-thousand-rejected"
GROUP = "array-jobs"
SERVICES = ["batch"]

_TAGS = {"sim2real": CHECK}
_TRUST = {
    "Version": "2012-10-17",
    "Statement": [
        {"Effect": "Allow", "Principal": {"Service": "batch.amazonaws.com"}, "Action": "sts:AssumeRole"}
    ],
}
# An unmanaged environment needs Batch to run its own ECS cluster and read log and network state;
# no instance is launched.
_SERVICE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Action": ["ecs:*", "logs:DescribeLogGroups", "logs:CreateLogGroup", "ec2:Describe*"],
            "Resource": "*",
        }
    ],
}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises on every error but the resource's not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _poll(read, done, what: str, budget_s: float = 240.0):
    """Read until ``done(value)`` holds; raise naming ``what`` and the last value when time runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen within {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _refusal(fn):
    """(code, message, request id) of the ClientError ``fn`` raises; a success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return (
            exc.response["Error"]["Code"],
            exc.response["Error"]["Message"],
            exc.response["ResponseMetadata"]["RequestId"],
        )
    raise AssertionError(f"the request was accepted, expected a refusal: {result!r}")


def _service_role(ctx, iam) -> str:
    name = ctx.unique_name("sim2real-batch-svc-")
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="batch-service", PolicyDocument=json.dumps(_SERVICE_POLICY))
    ctx.on_cleanup(
        _teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="batch-service"), "NoSuchEntity")
    )
    return arn


def _create_environment(ctx, batch, name: str, role_arn: str) -> None:
    """Create an UNMANAGED environment, retrying while the new role is not yet assumable."""
    for attempt in range(10):
        try:
            batch.create_compute_environment(
                computeEnvironmentName=name, type="UNMANAGED", serviceRole=role_arn, tags=_TAGS
            )
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ClientException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))


def _drop_environment(batch, name: str) -> None:
    batch.update_compute_environment(computeEnvironment=name, state="DISABLED")
    _poll(
        lambda: batch.describe_compute_environments(computeEnvironments=[name])["computeEnvironments"][0],
        lambda ce: ce["status"] in ("VALID", "INVALID") and ce["state"] == "DISABLED",
        "compute environment disabled",
    )
    batch.delete_compute_environment(computeEnvironment=name)
    _poll(
        lambda: batch.describe_compute_environments(computeEnvironments=[name])["computeEnvironments"],
        lambda ces: not ces or ces[0]["status"] == "DELETED",
        "compute environment deleted",
    )


def _drop_queue(batch, name: str) -> None:
    batch.update_job_queue(jobQueue=name, state="DISABLED")
    _poll(
        lambda: batch.describe_job_queues(jobQueues=[name])["jobQueues"][0],
        lambda q: q["status"] in ("VALID", "INVALID") and q["state"] == "DISABLED",
        "job queue disabled",
    )
    batch.delete_job_queue(jobQueue=name)
    _poll(
        lambda: batch.describe_job_queues(jobQueues=[name])["jobQueues"],
        lambda qs: not qs or qs[0]["status"] == "DELETED",
        "job queue deleted",
    )


def _named_jobs(batch, queue: str, prefix: str) -> set:
    """Every job name in ``queue`` that starts with ``prefix``, across all statuses."""
    names, token = set(), None
    while True:
        kwargs = {"jobQueue": queue, "filters": [{"name": "JOB_NAME", "values": [prefix + "*"]}]}
        if token:
            kwargs["nextToken"] = token
        page = batch.list_jobs(**kwargs)
        names |= {j["jobName"] for j in page["jobSummaryList"]}
        token = page.get("nextToken")
        if not token:
            return names


@tags(
    "axis:rejection",
    "cap:c1",
    "cap:c4",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """SubmitJob refuses an array size of 1 or 10001 with a ClientException naming the bound it broke,
    while a size of 2 is accepted with exactly children :0 and :1; a refused submission lists no job.

    Reference: https://docs.aws.amazon.com/batch/latest/userguide/array_jobs.html
    """
    batch = ctx.client("batch")
    iam = ctx.client("iam")

    role_arn = _service_role(ctx, iam)
    ce_name = ctx.unique_name("sim2real-batch-ce-")
    _create_environment(ctx, batch, ce_name, role_arn)
    ctx.on_cleanup(lambda: _drop_environment(batch, ce_name))
    ce = _poll(
        lambda: batch.describe_compute_environments(computeEnvironments=[ce_name])["computeEnvironments"][0],
        lambda c: c["status"] in ("VALID", "INVALID"),
        "compute environment settled",
    )
    assert ce["status"] == "VALID", f"compute environment ended {ce['status']!r}: {ce.get('statusReason')!r}"

    queue = ctx.unique_name("sim2real-batch-jq-")
    batch.create_job_queue(
        jobQueueName=queue,
        priority=1,
        computeEnvironmentOrder=[{"order": 1, "computeEnvironment": ce_name}],
        tags=_TAGS,
    )
    ctx.on_cleanup(lambda: _drop_queue(batch, queue))
    jq = _poll(
        lambda: batch.describe_job_queues(jobQueues=[queue])["jobQueues"][0],
        lambda q: q["status"] in ("VALID", "INVALID"),
        "job queue settled",
    )
    assert jq["status"] == "VALID", f"job queue ended {jq['status']!r}: {jq.get('statusReason')!r}"

    jd_name = ctx.unique_name("sim2real-batch-jd-")
    jd_arn = batch.register_job_definition(
        jobDefinitionName=jd_name,
        type="container",
        containerProperties={
            "image": "public.ecr.aws/amazonlinux/amazonlinux:2023",
            "command": ["true"],
            "resourceRequirements": [{"type": "VCPU", "value": "1"}, {"type": "MEMORY", "value": "512"}],
        },
        tags=_TAGS,
    )["jobDefinitionArn"]
    ctx.on_cleanup(lambda: batch.deregister_job_definition(jobDefinition=jd_arn))

    prefix = ctx.unique_name("sim2real-arr-")
    accepted_name = prefix + "-two"
    accepted = batch.submit_job(
        jobName=accepted_name, jobQueue=queue, jobDefinition=jd_name, arrayProperties={"size": 2}
    )
    parent = accepted["jobId"]
    ctx.on_cleanup(lambda: batch.terminate_job(jobId=parent, reason="array job cleanup"))

    children = _poll(
        lambda: {
            j["jobId"]: j["arrayProperties"]["index"]
            for j in batch.list_jobs(arrayJobId=parent, jobStatus="RUNNABLE")["jobSummaryList"]
        },
        lambda kids: len(kids) >= 2,
        "two RUNNABLE children of the size-2 array job",
    )
    assert children == {f"{parent}:0": 0, f"{parent}:1": 1}, (
        f"a size-2 array job has children {sorted(children.values())!r}, expected indexes [0, 1]"
    )
    described = batch.describe_jobs(jobs=[parent])["jobs"]
    assert [j["arrayProperties"]["size"] for j in described] == [2], (
        f"the parent's arrayProperties.size reads {[j.get('arrayProperties') for j in described]!r}"
    )
    beyond = batch.describe_jobs(jobs=[f"{parent}:2"])["jobs"]
    assert beyond == [], f"a size-2 array job has a child at index 2: {len(beyond)} job(s)"

    below_name = prefix + "-one"
    code, message, request_id = _refusal(
        lambda: batch.submit_job(
            jobName=below_name, jobQueue=queue, jobDefinition=jd_name, arrayProperties={"size": 1}
        )
    )
    assert (code, message) == (
        "ClientException",
        f"Error executing request, Exception : Array Job size must be greater than 1, RequestId: {request_id}",
    ), f"an array size of 1 was refused with {(code, message)!r}"

    above_name = prefix + "-over"
    code, message, request_id = _refusal(
        lambda: batch.submit_job(
            jobName=above_name, jobQueue=queue, jobDefinition=jd_name, arrayProperties={"size": 10001}
        )
    )
    assert (code, message) == (
        "ClientException",
        f"Error executing request, Exception : Array Job size cannot be greater than 10000, "
        f"RequestId: {request_id}",
    ), f"an array size of 10001 was refused with {(code, message)!r}"

    # The accepted job's presence in the same listing bounds the absence of the refused ones.
    listed = _poll(
        lambda: _named_jobs(batch, queue, prefix),
        lambda names: accepted_name in names,
        "the accepted array job listed by name",
    )
    assert listed == {accepted_name}, (
        f"jobs named under the run's prefix are {sorted(listed)!r}; only {accepted_name!r} was accepted"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
