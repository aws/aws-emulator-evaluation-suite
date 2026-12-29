"""submit-job-vcpus-override-leaves-resource-requirement-vcpu-in-force."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "submit-job-vcpus-override-leaves-resource-requirement-vcpu-in-force"
GROUP = "job-overrides"
SERVICES = ["batch"]

_IMAGE = "public.ecr.aws/amazonlinux/amazonlinux:2023"
_EC2_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"}, "Action": "sts:AssumeRole"}],
}
_CONTAINER_AGENT = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": [
            "ecs:RegisterContainerInstance", "ecs:DeregisterContainerInstance", "ecs:DiscoverPollEndpoint",
            "ecs:Poll", "ecs:StartTelemetrySession", "ecs:Submit*", "ecs:UpdateContainerInstancesState",
            "ecr:GetAuthorizationToken", "ecr:BatchGetImage", "ecr:GetDownloadUrlForLayer",
            "logs:CreateLogStream", "logs:PutLogEvents",
        ],
        "Resource": "*",
    }],
}


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait(ctx, read, ready, what: str, cap_s: float):
    left = ctx.time_left()
    left = 900.0 if left is None else left
    deadline = time.monotonic() + max(10.0, min(cap_s, left - 45.0))
    while True:
        value = read()
        if ready(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"gave up waiting for {what}; last read {value!r}")
        time.sleep(2)


def _environment(batch, name: str):
    found = batch.describe_compute_environments(computeEnvironments=[name])["computeEnvironments"]
    return found[0] if found else None


def _queue(batch, name: str):
    found = batch.describe_job_queues(jobQueues=[name])["jobQueues"]
    return found[0] if found else None


def _remove_environment(ctx, batch, name: str) -> None:
    """Disable the environment if needed, delete it and wait until Batch reports it gone."""
    if _environment(batch, name) is None:
        return
    env = _wait(ctx, lambda: _environment(batch, name),
                lambda e: e is None or e["status"] not in ("CREATING", "UPDATING"), f"{name} to settle", 300.0)
    if env is not None and env["state"] != "DISABLED":
        batch.update_compute_environment(computeEnvironment=name, state="DISABLED")
        _wait(ctx, lambda: _environment(batch, name),
              lambda e: e is None or (e["state"] == "DISABLED" and e["status"] in ("VALID", "INVALID")),
              f"{name} to disable", 300.0)
    batch.delete_compute_environment(computeEnvironment=name)
    _wait(ctx, lambda: _environment(batch, name), lambda e: e is None or e["status"] == "DELETED",
          f"{name} to be deleted", 480.0)


def _remove_queue(ctx, batch, name: str) -> None:
    """Disable the queue, delete it and wait until it no longer describes."""
    if _queue(batch, name) is None:
        return
    _wait(ctx, lambda: _queue(batch, name),
          lambda q: q is None or q["status"] not in ("CREATING", "UPDATING"), f"{name} to settle", 300.0)
    batch.update_job_queue(jobQueue=name, state="DISABLED")
    _wait(ctx, lambda: _queue(batch, name),
          lambda q: q is None or (q["state"] == "DISABLED" and q["status"] in ("VALID", "INVALID")),
          f"{name} to disable", 300.0)
    batch.delete_job_queue(jobQueue=name)
    _wait(ctx, lambda: _queue(batch, name), lambda q: q is None or q["status"] == "DELETED",
          f"{name} to be deleted", 300.0)


def _stop_job(ctx, batch, job_id: str) -> None:
    """Terminate the job and wait for a terminal status, so its queue can be deleted."""
    batch.terminate_job(jobId=job_id, reason="sim2real cleanup")
    _wait(ctx, lambda: batch.describe_jobs(jobs=[job_id])["jobs"],
          lambda jobs: not jobs or jobs[0]["status"] in ("SUCCEEDED", "FAILED"), f"job {job_id} to stop", 300.0)


def _node_profile(ctx, iam, label: str) -> str:
    """An instance profile whose role carries only what the container agent needs."""
    name = ctx.unique_name("sim2real-bovr-node-")
    labels = [{"Key": "sim2real", "Value": label}]
    iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(_EC2_TRUST), Tags=labels)
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="container-agent", PolicyDocument=json.dumps(_CONTAINER_AGENT))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="container-agent"),
                             "NoSuchEntity"))
    arn = iam.create_instance_profile(InstanceProfileName=name, Tags=labels)["InstanceProfile"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_instance_profile(InstanceProfileName=name), "NoSuchEntity"))
    iam.add_role_to_instance_profile(InstanceProfileName=name, RoleName=name)
    ctx.on_cleanup(_teardown(lambda: iam.remove_role_from_instance_profile(InstanceProfileName=name, RoleName=name),
                             "NoSuchEntity"))
    # fixed-wait: IAM exposes no signal for when EC2 can resolve a new instance profile.
    time.sleep(10)
    return arn


def _described(ctx, batch, job_id: str) -> dict:
    jobs = _wait(ctx, lambda: batch.describe_jobs(jobs=[job_id])["jobs"], bool, f"job {job_id} to describe", 120.0)
    return jobs[0]


def _requirements(job: dict) -> dict:
    return {r["type"]: r["value"] for r in job["container"]["resourceRequirements"]}


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:representation", "dp:api", "plane:data")
def run(ctx) -> None:
    """A deprecated containerOverrides.vcpus is recorded on the job but leaves the job definition's VCPU
    resourceRequirement in force; only a VCPU resourceRequirements override replaces it.

    Reference: https://docs.aws.amazon.com/batch/latest/userguide/override-resource-requirements.html
    Reference: https://docs.aws.amazon.com/batch/latest/APIReference/API_ContainerOverrides.html
    """
    batch = ctx.client("batch")
    iam = ctx.client("iam")
    label = ctx.unique_name("sim2real-bovr-")
    net = ctx.network()
    profile_arn = _node_profile(ctx, iam, label)

    env_name = ctx.unique_name("sim2real-bovr-ce-")
    ctx.on_cleanup(lambda: _remove_environment(ctx, batch, env_name))
    batch.create_compute_environment(
        computeEnvironmentName=env_name, type="MANAGED", state="ENABLED",
        computeResources={
            "type": "EC2", "allocationStrategy": "BEST_FIT_PROGRESSIVE",
            "minvCpus": 0, "maxvCpus": 2, "instanceTypes": ["c5.large"],
            "subnets": net.subnet_ids, "securityGroupIds": [net.security_group_id],
            "instanceRole": profile_arn, "tags": {"sim2real": label},
        },
        tags={"sim2real": label},
    )
    env = _wait(ctx, lambda: _environment(batch, env_name),
                lambda e: e is not None and e["status"] in ("VALID", "INVALID"), "environment validation", 300.0)
    assert env["status"] == "VALID", f"environment settled {env['status']!r}: {env.get('statusReason')!r}"
    # Disabled with no minimum: the queue still takes jobs, but no instance is launched for them.
    batch.update_compute_environment(computeEnvironment=env_name, state="DISABLED")
    env = _wait(ctx, lambda: _environment(batch, env_name),
                lambda e: e["state"] == "DISABLED" and e["status"] in ("VALID", "INVALID"), "disable", 300.0)
    assert env["status"] == "VALID", f"disabled environment settled {env['status']!r}"

    queue_name = ctx.unique_name("sim2real-bovr-jq-")
    ctx.on_cleanup(lambda: _remove_queue(ctx, batch, queue_name))
    batch.create_job_queue(
        jobQueueName=queue_name, state="ENABLED", priority=1,
        computeEnvironmentOrder=[{"order": 1, "computeEnvironment": env_name}], tags={"sim2real": label},
    )
    queue = _wait(ctx, lambda: _queue(batch, queue_name),
                  lambda q: q is not None and q["status"] in ("VALID", "INVALID"), "queue validation", 300.0)
    assert queue["status"] == "VALID", f"queue settled {queue['status']!r}: {queue.get('statusReason')!r}"

    definition_name = ctx.unique_name("sim2real-bovr-jd-")
    definition = batch.register_job_definition(
        jobDefinitionName=definition_name, type="container", platformCapabilities=["EC2"],
        containerProperties={
            "image": _IMAGE, "command": ["true"],
            "resourceRequirements": [{"type": "VCPU", "value": "1"}, {"type": "MEMORY", "value": "512"}],
        },
        tags={"sim2real": label},
    )
    definition_arn = definition["jobDefinitionArn"]
    ctx.on_cleanup(lambda: batch.deregister_job_definition(jobDefinition=definition_arn))

    replaced_name = ctx.unique_name("sim2real-bovr-rr-")
    replaced_id = batch.submit_job(
        jobName=replaced_name, jobQueue=queue_name, jobDefinition=definition_arn,
        containerOverrides={"resourceRequirements": [{"type": "VCPU", "value": "2"}]},
    )["jobId"]
    ctx.on_cleanup(lambda: _stop_job(ctx, batch, replaced_id))

    legacy_name = ctx.unique_name("sim2real-bovr-lg-")
    legacy_id = batch.submit_job(
        jobName=legacy_name, jobQueue=queue_name, jobDefinition=definition_arn, containerOverrides={"vcpus": 2},
    )["jobId"]
    ctx.on_cleanup(lambda: _stop_job(ctx, batch, legacy_id))

    replaced = _described(ctx, batch, replaced_id)
    assert replaced["jobName"] == replaced_name, f"described job is named {replaced['jobName']!r}"
    assert _requirements(replaced) == {"VCPU": "2", "MEMORY": "512"}, (
        f"a VCPU resourceRequirements override left the job with {_requirements(replaced)!r}"
    )

    legacy = _described(ctx, batch, legacy_id)
    assert legacy["jobName"] == legacy_name, f"described job is named {legacy['jobName']!r}"
    assert legacy["container"].get("vcpus") == 2, (
        f"the job records containerOverrides.vcpus as {legacy['container'].get('vcpus')!r}"
    )
    assert _requirements(legacy) == {"VCPU": "1", "MEMORY": "512"}, (
        f"containerOverrides.vcpus changed the resourceRequirements to {_requirements(legacy)!r}"
    )
    assert legacy["jobDefinition"] == definition_arn, f"the job runs definition {legacy['jobDefinition']!r}"

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
