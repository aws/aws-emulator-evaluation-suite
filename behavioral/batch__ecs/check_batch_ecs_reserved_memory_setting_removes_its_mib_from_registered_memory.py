"""batch-ecs-reserved-memory-setting-removes-its-mib-from-registered-memory."""
from __future__ import annotations

import base64
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-ecs-reserved-memory-setting-removes-its-mib-from-registered-memory"
GROUP = "compute-resource-memory"
SERVICES = ["batch", "ecs"]

_INSTANCE_TYPE = "c5.large"
# AWS-published Amazon Linux 2023 image index, pinned by digest.
_IMAGE = (
    "public.ecr.aws/amazonlinux/amazonlinux@sha256:"
    "47a249649c57ca32b2d4bd5f46149383d5852610eb2c6230e33ce9c3ab8c8459"
)
_RESERVE_MIB = 288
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


def _user_data(reserve_mib: int) -> str:
    """MIME multipart user data that appends the agent's memory reservation to its config."""
    body = (
        "MIME-Version: 1.0\n"
        'Content-Type: multipart/mixed; boundary="==RESERVE=="\n\n'
        "--==RESERVE==\n"
        'Content-Type: text/x-shellscript; charset="us-ascii"\n\n'
        "#!/bin/bash\n"
        f"echo ECS_RESERVED_MEMORY={reserve_mib} >> /etc/ecs/ecs.config\n\n"
        "--==RESERVE==--\n"
    )
    return base64.b64encode(body.encode()).decode()


def _probe_script(reserve_mib: int, registered_mib: int) -> str:
    """Exit 0 when MemTotal in MiB less the reserve equals the registered memory, else 100 + gap."""
    return (
        "t=0; while read k v u; do [ \"$k\" = MemTotal: ] && t=$v; done < /proc/meminfo; "
        f"d=$(( t / 1024 - {reserve_mib} - {registered_mib} )); "
        "[ $d -eq 0 ] && exit 0; c=$(( d + 100 )); "
        "[ $c -lt 1 ] && c=1; [ $c -gt 255 ] && c=255; exit $c"
    )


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


def _stop_job(batch, job_id: str) -> None:
    jobs = batch.describe_jobs(jobs=[job_id])["jobs"]
    if jobs and jobs[0]["status"] not in ("SUCCEEDED", "FAILED"):
        batch.terminate_job(jobId=job_id, reason="sim2real teardown")


def _instances(ecs, cluster: str) -> list:
    arns = ecs.list_container_instances(cluster=cluster)["containerInstanceArns"]
    if not arns:
        return []
    return ecs.describe_container_instances(cluster=cluster, containerInstances=arns)["containerInstances"]


def _amount(resources: list, kind: str) -> int:
    values = [r["integerValue"] for r in resources if r["name"] == kind]
    assert len(values) == 1, f"expected one {kind} resource, got {resources!r}"
    return values[0]


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A compute resource whose agent sets ECS_RESERVED_MEMORY registers in ECS exactly its kernel's
    total memory in MiB less that reserve, as a job on that resource measures from /proc/meminfo.

    Reference: https://docs.aws.amazon.com/batch/latest/userguide/ecs-reserved-memory.html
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
    template = ctx.unique_name("sim2real-xsvc-lt-")
    ec2.create_launch_template(
        LaunchTemplateName=template,
        LaunchTemplateData={"UserData": _user_data(_RESERVE_MIB)},
        TagSpecifications=[{"ResourceType": "launch-template", "Tags": tag_list}],
    )
    ctx.on_cleanup(_teardown(lambda: ec2.delete_launch_template(LaunchTemplateName=template),
                             "InvalidLaunchTemplateName.NotFoundException"))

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
            "launchTemplate": {"launchTemplateName": template, "version": "$Latest"},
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

    instance = _wait_for(ctx, lambda: _instances(ecs, cluster),
                         lambda cis: len(cis) == 1 and cis[0]["status"] == "ACTIVE" and cis[0]["agentConnected"],
                         "one connected container instance", 900.0)[0]
    registered = _amount(instance["registeredResources"], "MEMORY")
    assert _amount(instance["remainingResources"], "MEMORY") == registered, (
        f"idle instance offers {_amount(instance['remainingResources'], 'MEMORY')!r} of {registered!r} MiB"
    )

    definition = ctx.unique_name("sim2real-xsvc-jd-")
    batch.register_job_definition(
        jobDefinitionName=definition,
        type="container",
        containerProperties={
            "image": _IMAGE,
            "command": ["/bin/sh", "-c", _probe_script(_RESERVE_MIB, registered)],
            "resourceRequirements": [{"type": "VCPU", "value": "1"}, {"type": "MEMORY", "value": "128"}],
            "logConfiguration": {"logDriver": "json-file"},
        },
        tags=tag_map,
    )
    ctx.on_cleanup(lambda: batch.deregister_job_definition(jobDefinition=f"{definition}:1"))
    ctx.on_cleanup(lambda: _remove_task_family(ecs, definition))

    job_id = batch.submit_job(jobName=ctx.unique_name("sim2real-xsvc-job-"), jobQueue=queue,
                              jobDefinition=definition)["jobId"]
    ctx.on_cleanup(lambda: _stop_job(batch, job_id))
    job = _wait_for(ctx, lambda: batch.describe_jobs(jobs=[job_id])["jobs"][0],
                    lambda j: j["status"] in ("SUCCEEDED", "FAILED"), "the measuring job finishing", 600.0)
    exit_code = job.get("container", {}).get("exitCode")
    assert job["status"] == "SUCCEEDED" and exit_code == 0, (
        f"MemTotal MiB less the {_RESERVE_MIB} MiB reserve did not equal the registered {registered} MiB: "
        f"job {job['status']!r}, exit code {exit_code!r} (100 + MiB difference), "
        f"reason {job.get('statusReason')!r}"
    )
    task = ecs.describe_tasks(cluster=cluster, tasks=[job["container"]["taskArn"]])["tasks"]
    assert len(task) == 1 and task[0]["containerInstanceArn"] == instance["containerInstanceArn"], (
        "the measuring job's ECS task did not run on the compute environment's only container instance"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
