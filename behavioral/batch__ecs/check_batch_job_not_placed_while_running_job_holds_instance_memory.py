"""batch-job-not-placed-while-running-job-holds-instance-memory."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-job-not-placed-while-running-job-holds-instance-memory"
GROUP = "compute-resource-memory"
SERVICES = ["batch", "ecs"]

_INSTANCE_TYPE = "c5.large"
# AWS-published Amazon Linux 2023 image index, pinned by digest.
_IMAGE = (
    "public.ecr.aws/amazonlinux/amazonlinux@sha256:"
    "47a249649c57ca32b2d4bd5f46149383d5852610eb2c6230e33ce9c3ab8c8459"
)
_HOLDER_MIB = 512
_AGENT_ACTIONS = [
    "ec2:DescribeTags",
    "ecs:CreateCluster",
    "ecs:DeregisterContainerInstance",
    "ecs:DiscoverPollEndpoint",
    "ecs:Poll",
    "ecs:RegisterContainerInstance",
    "ecs:StartTelemetrySession",
    "ecs:Submit*",
    "ecs:UpdateContainerInstancesState",
    "ecs:ListTagsForResource",
    "ecs:TagResource",
]
_WAITING = ("SUBMITTED", "PENDING", "RUNNABLE")


def _teardown(undo, *not_found: str):
    """Run ``undo()``; only the resource's own not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_for(ctx, read, done, what: str, cap_s: float):
    """Read until ``done(value)``; raises naming ``what`` when the time runs out."""
    left = ctx.time_left()
    limit = cap_s if left is None else min(cap_s, max(left - 30.0, 1.0))
    end = time.monotonic() + limit
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() >= end:
            raise AssertionError(f"{what} did not happen within {limit:.0f}s; last read {value!r}")
        time.sleep(2.0)


def _agent_profile(ctx, iam, tag_list) -> str:
    """An instance profile whose role lets the container agent join and report to its cluster."""
    name = ctx.unique_name("sim2real-xsvc-agent-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"}, "Action": "sts:AssumeRole"}
        ],
    }
    iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust), Tags=tag_list)
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    policy = {"Version": "2012-10-17",
              "Statement": [{"Effect": "Allow", "Action": _AGENT_ACTIONS, "Resource": "*"}]}
    iam.put_role_policy(RoleName=name, PolicyName="agent", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="agent"),
                             "NoSuchEntity"))
    arn = iam.create_instance_profile(InstanceProfileName=name, Tags=tag_list)["InstanceProfile"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_instance_profile(InstanceProfileName=name),
                             "NoSuchEntity"))
    iam.add_role_to_instance_profile(InstanceProfileName=name, RoleName=name)
    ctx.on_cleanup(_teardown(
        lambda: iam.remove_role_from_instance_profile(InstanceProfileName=name, RoleName=name),
        "NoSuchEntity"))
    # fixed-wait: IAM exposes no signal that a new instance profile is usable by EC2.
    time.sleep(10)
    return arn


def _security_group(ctx, ec2, vpc_id: str, tag_list) -> str:
    """A group with no inbound rule; its default egress lets the agent and image pull out."""
    name = ctx.unique_name("sim2real-xsvc-sg-")
    sg = ec2.create_security_group(
        GroupName=name, Description="sim2real batch compute resources", VpcId=vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": tag_list}],
    )["GroupId"]
    ctx.on_cleanup(lambda: _delete_group(ec2, sg))
    return sg


def _delete_group(ec2, sg: str) -> None:
    """Delete the group, waiting out the network interfaces of instances still terminating."""
    for attempt in range(10):
        try:
            ec2.delete_security_group(GroupId=sg)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "InvalidGroup.NotFound":
                return
            if code != "DependencyViolation" or attempt == 9:
                raise
        time.sleep(min(2.0 * 2 ** attempt, 30.0))


def _describe_ce(batch, name: str):
    found = batch.describe_compute_environments(computeEnvironments=[name])["computeEnvironments"]
    return found[0] if found else None


def _describe_queue(batch, name: str):
    found = batch.describe_job_queues(jobQueues=[name])["jobQueues"]
    return found[0] if found else None


def _remove_environment(ctx, batch, name: str) -> None:
    if _describe_ce(batch, name) is None:
        return
    batch.update_compute_environment(computeEnvironment=name, state="DISABLED")
    _wait_for(ctx, lambda: _describe_ce(batch, name),
              lambda ce: ce is None or (ce["state"] == "DISABLED" and ce["status"] in ("VALID", "INVALID")),
              f"compute environment {name} settling as DISABLED", 300.0)
    batch.delete_compute_environment(computeEnvironment=name)
    _wait_for(ctx, lambda: _describe_ce(batch, name),
              lambda ce: ce is None or ce["status"] == "DELETED",
              f"compute environment {name} deletion", 480.0)


def _remove_queue(ctx, batch, name: str) -> None:
    if _describe_queue(batch, name) is None:
        return
    batch.update_job_queue(jobQueue=name, state="DISABLED")
    _wait_for(ctx, lambda: _describe_queue(batch, name),
              lambda q: q is None or (q["state"] == "DISABLED" and q["status"] in ("VALID", "INVALID")),
              f"job queue {name} settling as DISABLED", 180.0)
    batch.delete_job_queue(jobQueue=name)
    _wait_for(ctx, lambda: _describe_queue(batch, name),
              lambda q: q is None or q["status"] == "DELETED",
              f"job queue {name} deletion", 300.0)


def _stop_job(batch, job_id: str) -> None:
    jobs = batch.describe_jobs(jobs=[job_id])["jobs"]
    if jobs and jobs[0]["status"] not in ("SUCCEEDED", "FAILED"):
        batch.terminate_job(jobId=job_id, reason="sim2real teardown")


def _remove_task_family(ecs, family: str) -> None:
    """Deregister and delete the ECS task definitions registered for the job definition's family."""
    arns = []
    for status in ("ACTIVE", "INACTIVE"):
        pages = ecs.get_paginator("list_task_definitions").paginate(familyPrefix=family, status=status)
        own = [a for page in pages for a in page["taskDefinitionArns"]
               if a.rsplit("/", 1)[-1].rsplit(":", 1)[0] == family]
        if status == "ACTIVE":
            for arn in own:
                ecs.deregister_task_definition(taskDefinition=arn)
        arns += own
    for start in range(0, len(arns), 10):
        failures = ecs.delete_task_definitions(taskDefinitions=arns[start:start + 10])["failures"]
        if failures:
            raise AssertionError(f"task definition deletes failed: {failures!r}")


def _job(batch, job_id: str) -> dict:
    jobs = batch.describe_jobs(jobs=[job_id])["jobs"]
    assert len(jobs) == 1, f"DescribeJobs returned {len(jobs)} jobs for one submitted job"
    return jobs[0]


def _instances(ecs, cluster: str) -> list:
    arns = ecs.list_container_instances(cluster=cluster)["containerInstanceArns"]
    if not arns:
        return []
    return ecs.describe_container_instances(cluster=cluster, containerInstances=arns)["containerInstances"]


def _amount(resources: list, kind: str) -> int:
    values = [r["integerValue"] for r in resources if r["name"] == kind]
    assert len(values) == 1, f"expected one {kind} resource, got {resources!r}"
    return values[0]


def _submit(ctx, batch, queue: str, definition: str, memory_mib: int, command: list) -> str:
    job_id = batch.submit_job(
        jobName=ctx.unique_name("sim2real-xsvc-job-"),
        jobQueue=queue,
        jobDefinition=definition,
        containerOverrides={
            "command": command,
            "resourceRequirements": [
                {"type": "VCPU", "value": "1"},
                {"type": "MEMORY", "value": str(memory_mib)},
            ],
        },
    )["jobId"]
    ctx.on_cleanup(lambda: _stop_job(batch, job_id))
    return job_id


@tags("axis:negative-delivery", "cap:c3", "cap:c4", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A running job's memory leaves an instance's ECS remaining memory, and a job needing more than
    what remains is not placed until that job ends, then runs on the same instance.

    Reference: https://docs.aws.amazon.com/batch/latest/userguide/viewing-memory.html
    Reference: https://docs.aws.amazon.com/batch/latest/userguide/memory-management.html
    """
    batch = ctx.client("batch")
    ecs = ctx.client("ecs")
    ec2 = ctx.client("ec2")
    iam = ctx.client("iam")
    label = ctx.unique_name("sim2real-xsvc-")
    tag_map = {"sim2real": label}
    tag_list = [{"Key": "sim2real", "Value": label}]

    net = ctx.network()
    sg = _security_group(ctx, ec2, net.vpc_id, tag_list)
    profile_arn = _agent_profile(ctx, iam, tag_list)

    ce_name = ctx.unique_name("sim2real-xsvc-ce-")
    ctx.on_cleanup(lambda: _remove_environment(ctx, batch, ce_name))
    batch.create_compute_environment(
        computeEnvironmentName=ce_name,
        type="MANAGED",
        state="ENABLED",
        computeResources={
            "type": "EC2",
            "allocationStrategy": "BEST_FIT_PROGRESSIVE",
            "minvCpus": 2,
            "desiredvCpus": 2,
            "maxvCpus": 2,
            "instanceTypes": [_INSTANCE_TYPE],
            "subnets": net.subnet_ids,
            "securityGroupIds": [sg],
            "instanceRole": profile_arn,
            "tags": tag_map,
        },
        tags=tag_map,
    )
    ce = _wait_for(ctx, lambda: _describe_ce(batch, ce_name),
                   lambda c: c is not None and c["status"] in ("VALID", "INVALID"),
                   "compute environment validation", 300.0)
    assert ce["status"] == "VALID", f"compute environment became {ce['status']!r}, expected 'VALID'"
    cluster = ce["ecsClusterArn"]

    queue = ctx.unique_name("sim2real-xsvc-jq-")
    ctx.on_cleanup(lambda: _remove_queue(ctx, batch, queue))
    batch.create_job_queue(jobQueueName=queue, state="ENABLED", priority=1,
                           computeEnvironmentOrder=[{"order": 1, "computeEnvironment": ce_name}],
                           tags=tag_map)
    _wait_for(ctx, lambda: _describe_queue(batch, queue),
              lambda q: q is not None and q["status"] == "VALID", "job queue validation", 180.0)

    definition = ctx.unique_name("sim2real-xsvc-jd-")
    batch.register_job_definition(
        jobDefinitionName=definition,
        type="container",
        containerProperties={
            "image": _IMAGE,
            "command": ["/bin/sh", "-c", "true"],
            "resourceRequirements": [{"type": "VCPU", "value": "1"}, {"type": "MEMORY", "value": "128"}],
            "logConfiguration": {"logDriver": "json-file"},
        },
        tags=tag_map,
    )
    ctx.on_cleanup(lambda: batch.deregister_job_definition(jobDefinition=f"{definition}:1"))
    ctx.on_cleanup(lambda: _remove_task_family(ecs, definition))

    idle = _wait_for(ctx, lambda: _instances(ecs, cluster),
                     lambda cis: len(cis) == 1 and cis[0]["status"] == "ACTIVE" and cis[0]["agentConnected"],
                     "one connected container instance", 900.0)[0]
    ci_arn = idle["containerInstanceArn"]
    registered = _amount(idle["registeredResources"], "MEMORY")
    assert _amount(idle["remainingResources"], "MEMORY") == registered, (
        f"idle instance offers {_amount(idle['remainingResources'], 'MEMORY')!r} of {registered!r} MiB"
    )

    holder = _submit(ctx, batch, queue, definition, _HOLDER_MIB, ["/bin/sh", "-c", "sleep 900"])
    started = time.monotonic()
    _wait_for(ctx, lambda: _job(batch, holder)["status"],
              lambda s: s == "RUNNING", "the 512 MiB job reaching RUNNING", 600.0)
    latency = time.monotonic() - started
    busy = _wait_for(ctx, lambda: _instances(ecs, cluster),
                     lambda cis: len(cis) == 1 and cis[0]["runningTasksCount"] == 1,
                     "the running job's task on the instance", 120.0)[0]
    assert _amount(busy["remainingResources"], "MEMORY") == registered - _HOLDER_MIB, (
        f"with a {_HOLDER_MIB} MiB job running, remaining memory was "
        f"{_amount(busy['remainingResources'], 'MEMORY')!r}, expected {registered - _HOLDER_MIB!r}"
    )

    # Needs one MiB more than the instance has left, but less than it registered.
    blocked = _submit(ctx, batch, queue, definition, registered - _HOLDER_MIB + 1,
                      ["/bin/sh", "-c", "true"])
    window = max(30.0, 3.0 * latency)
    hold_end = time.monotonic() + window
    seen = []
    while time.monotonic() < hold_end:
        state = _job(batch, blocked)["status"]
        tasks = _instances(ecs, cluster)[0]["runningTasksCount"]
        if state not in _WAITING or tasks != 1:
            seen.append((state, tasks))
        time.sleep(2.0)
    assert seen == [], (
        f"a job needing {registered - _HOLDER_MIB + 1} MiB moved past RUNNABLE while only "
        f"{registered - _HOLDER_MIB} MiB remained: (status, running tasks) reads {seen!r}"
    )
    assert _job(batch, holder)["status"] == "RUNNING", "the memory-holding job ended during the hold"

    batch.terminate_job(jobId=holder, reason="release the instance memory")
    done = _wait_for(ctx, lambda: _job(batch, blocked),
                     lambda j: j["status"] in ("SUCCEEDED", "FAILED"),
                     "the larger job finishing once memory was released", 600.0)
    assert done["status"] == "SUCCEEDED", (
        f"the larger job ended {done['status']!r} ({done.get('statusReason')!r}), expected 'SUCCEEDED'"
    )
    task_arn = done["container"]["taskArn"]
    task = ecs.describe_tasks(cluster=cluster, tasks=[task_arn])["tasks"]
    assert len(task) == 1 and task[0]["containerInstanceArn"] == ci_arn, (
        "the larger job's ECS task did not run on the compute environment's only container instance"
    )
    assert _job(batch, holder)["status"] == "FAILED", (
        f"the terminated job ended {_job(batch, holder)['status']!r}, expected 'FAILED'"
    )

    freed = _wait_for(ctx, lambda: _instances(ecs, cluster),
                      lambda cis: len(cis) == 1 and cis[0]["runningTasksCount"] == 0,
                      "the instance running no task", 180.0)[0]
    assert _amount(freed["remainingResources"], "MEMORY") == registered, (
        f"after both jobs ended remaining memory was {_amount(freed['remainingResources'], 'MEMORY')!r}, "
        f"expected the registered {registered!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
