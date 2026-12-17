"""multinode-job-for-a-type-the-environment-cannot-launch-gets-no-instance."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "multinode-job-for-a-type-the-environment-cannot-launch-gets-no-instance"
GROUP = "multinode-placement"
SERVICES = ["batch", "ec2"]

_INSTANCE_TYPE = "c6i.large"
_OTHER_TYPE = "c6a.large"
_IMAGE = (
    "public.ecr.aws/amazonlinux/amazonlinux@sha256:"
    "47a249649c57ca32b2d4bd5f46149383d5852610eb2c6230e33ce9c3ab8c8459"
)
_UNPLACEABLE = "MISCONFIGURATION:JOB_RESOURCE_REQUIREMENT"
_CIDR = "10.217.0.0/16"
_SUBNET_CIDR = "10.217.8.0/24"
_LIVE_STATES = ["pending", "running", "shutting-down", "stopping", "stopped"]
_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"

# Each bound is a deadline for one asynchronous step, never a pause.
_PROFILE_SETTLE_S = 120      # a new instance profile and role become readable through IAM
_CE_SETTLE_S = 600           # a managed EC2 environment builds its cluster and scaling group
_FLEET_S = 900               # the scaling group launches and runs the requested instances
_CE_GONE_S = 900             # deleting the environment removes its scaling group and cluster
_TERMINATED_S = 600          # the environment's instances reach terminated after its delete
_JOB_DONE_S = 900            # the matching job gets an instance, pulls its image and exits
_DIAGNOSED_S = 900           # Batch evaluates the queue head and records why it cannot place it
_QUEUE_S = 300               # a job queue settles after a create, update or delete

_BATCH_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "batch.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}
_EC2_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}


def _service_policy(instance_role_arn: str) -> str:
    """What Batch needs to run a managed EC2 environment through a scaling group."""
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": [
                "ec2:Describe*", "ec2:CreateLaunchTemplate", "ec2:CreateLaunchTemplateVersion",
                "ec2:DeleteLaunchTemplate", "ec2:RunInstances", "ec2:TerminateInstances",
                "ec2:CreateTags", "autoscaling:*", "ecs:*", "logs:CreateLogGroup",
                "logs:CreateLogStream", "logs:PutLogEvents", "logs:DescribeLogGroups",
                "iam:GetInstanceProfile", "iam:GetRole"], "Resource": "*"},
            {"Effect": "Allow", "Action": "iam:PassRole", "Resource": instance_role_arn},
            {"Effect": "Allow", "Action": "iam:CreateServiceLinkedRole", "Resource": "*",
             "Condition": {"StringEquals": {"iam:AWSServiceName": [
                 "autoscaling.amazonaws.com", "ecs.amazonaws.com"]}}},
        ],
    })


_AGENT_POLICY = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Resource": "*", "Action": [
        "ec2:DescribeTags", "ecs:CreateCluster", "ecs:DeregisterContainerInstance",
        "ecs:DiscoverPollEndpoint", "ecs:Poll", "ecs:RegisterContainerInstance",
        "ecs:StartTelemetrySession", "ecs:UpdateContainerInstancesState", "ecs:Submit*",
        "ecs:TagResource", "logs:CreateLogStream", "logs:PutLogEvents"]}],
})


def _shaped(value: str, pattern: str, what: str) -> str:
    """Return ``value`` once it has the documented form ``pattern``."""
    assert re.fullmatch(pattern, value), f"{what} has unexpected form {value!r}"
    return value


def _gone_ok(undo, *codes: str):
    """Run ``undo``; only the resource's own not-found codes count as already deleted."""
    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise
    return go


def _until(read, ok, deadline_s: float, what: str):
    """Read until ``ok(value)``; raise with the last value once ``deadline_s`` passes."""
    end = time.monotonic() + deadline_s
    value = read()
    while not ok(value):
        if time.monotonic() > end:
            raise AssertionError(f"{what}: not reached in {deadline_s:.0f}s, last read {value!r}")
        time.sleep(2)
        value = read()
    return value


def _after_dependents(undo, deadline_s: float = 240.0):
    """Retry a network delete refused while a released interface still holds it."""
    def go() -> None:
        end = time.monotonic() + deadline_s
        pause = 2.0
        for _ in range(10):
            try:
                undo()
                return
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "DependencyViolation" or time.monotonic() > end:
                    raise
            time.sleep(pause)
            pause = min(pause * 2, 30.0)
        undo()
    return go


def _drop_role(iam, role: str, policy: str) -> None:
    _gone_ok(lambda: iam.delete_role_policy(RoleName=role, PolicyName=policy), "NoSuchEntity")()
    _gone_ok(lambda: iam.delete_role(RoleName=role), "NoSuchEntity")()


def _drop_profile(iam, profile: str, role: str) -> None:
    _gone_ok(lambda: iam.remove_role_from_instance_profile(
        InstanceProfileName=profile, RoleName=role), "NoSuchEntity")()
    _gone_ok(lambda: iam.delete_instance_profile(InstanceProfileName=profile), "NoSuchEntity")()


def _environment(batch, name: str):
    found = batch.describe_compute_environments(computeEnvironments=[name])["computeEnvironments"]
    return found[0] if found else None


def _fleet(ec2, name: str) -> dict:
    """Instance id -> description for every not-yet-terminated instance the environment owns."""
    pages = ec2.get_paginator("describe_instances").paginate(Filters=[
        {"Name": "tag:sim2real-ce", "Values": [name]},
        {"Name": "instance-state-name", "Values": _LIVE_STATES},
    ])
    return {i["InstanceId"]: i for p in pages for r in p["Reservations"] for i in r["Instances"]}


def _remove_environment(batch, ec2, name: str) -> None:
    """Disable, delete and wait out the environment, then wait for its instances to terminate."""
    env = _environment(batch, name)
    if env is not None and env["state"] != "DISABLED":
        batch.update_compute_environment(computeEnvironment=name, state="DISABLED")
    if env is not None:
        _until(lambda: _environment(batch, name),
               lambda e: e is None or (e["state"] == "DISABLED" and e["status"] in ("VALID", "INVALID")),
               _CE_SETTLE_S, f"environment {name} disabled")
        if _environment(batch, name) is not None:
            batch.delete_compute_environment(computeEnvironment=name)
        _until(lambda: _environment(batch, name), lambda e: e is None, _CE_GONE_S,
               f"environment {name} deleted")
    _until(lambda: _fleet(ec2, name), lambda f: f == {}, _TERMINATED_S,
           f"instances of environment {name} terminated")


def _every_instance(ec2, name: str) -> dict:
    """Instance id -> type for every instance the environment ever launched, terminated included."""
    pages = ec2.get_paginator("describe_instances").paginate(
        Filters=[{"Name": "tag:sim2real-ce", "Values": [name]}])
    return {i["InstanceId"]: i["InstanceType"] for p in pages for r in p["Reservations"] for i in r["Instances"]}


def _queue_state(batch, name: str):
    found = batch.describe_job_queues(jobQueues=[name])["jobQueues"]
    return found[0] if found else None


def _remove_queue(batch, name: str) -> None:
    """Disable, delete and wait out the job queue."""
    queue = _queue_state(batch, name)
    if queue is None:
        return
    if queue["state"] != "DISABLED":
        batch.update_job_queue(jobQueue=name, state="DISABLED")
    _until(lambda: _queue_state(batch, name),
           lambda q: q is None or (q["state"] == "DISABLED" and q["status"] in ("VALID", "INVALID")),
           _QUEUE_S, f"job queue {name} disabled")
    if _queue_state(batch, name) is not None:
        batch.delete_job_queue(jobQueue=name)
    _until(lambda: _queue_state(batch, name), lambda q: q is None, _QUEUE_S, f"job queue {name} deleted")


def _job(batch, job_id: str) -> dict:
    return batch.describe_jobs(jobs=[job_id])["jobs"][0]


def _stop_job(batch, job_id: str) -> None:
    """Terminate a job unless it already ended, then wait for its terminal status."""
    if _job(batch, job_id)["status"] not in ("SUCCEEDED", "FAILED"):
        batch.terminate_job(jobId=job_id, reason="teardown")
    _until(lambda: _job(batch, job_id)["status"], lambda s: s in ("SUCCEEDED", "FAILED"),
           _QUEUE_S, f"job {job_id} ended")


def _node_task_definition(batch, ecs, cluster: str, job_id: str) -> str:
    """The ECS task definition Batch registered to run node 0 of a multi-node job, read off its task."""
    node = _job(batch, f"{job_id}#0")
    task = node["container"]["taskArn"]
    [described] = ecs.describe_tasks(cluster=cluster, tasks=[task])["tasks"]
    return described["taskDefinitionArn"]


def _drop_task_definition(ecs, arn: str) -> None:
    """Deregister a task definition revision Batch registered, then delete it."""
    status = ecs.describe_task_definition(taskDefinition=arn)["taskDefinition"]["status"]
    if status == "ACTIVE":
        ecs.deregister_task_definition(taskDefinition=arn)
    if status != "DELETE_IN_PROGRESS":
        failures = ecs.delete_task_definitions(taskDefinitions=[arn])["failures"]
        assert failures == [], f"deleting task definition {arn} failed: {failures!r}"


def _definition(batch, ctx, instance_type: str) -> str:
    """Register a one-node multi-node parallel definition pinned to ``instance_type``."""
    name = ctx.unique_name("sim2real-xsvc-mnpjd-")
    out = batch.register_job_definition(
        jobDefinitionName=name, type="multinode",
        nodeProperties={"numNodes": 1, "mainNode": 0, "nodeRangeProperties": [{
            "targetNodes": "0:",
            "container": {
                "instanceType": instance_type, "image": _IMAGE, "command": ["true"],
                "resourceRequirements": [{"type": "VCPU", "value": "1"}, {"type": "MEMORY", "value": "512"}],
                "logConfiguration": {"logDriver": "json-file"},
            }}]},
        tags={"sim2real": CHECK})
    arn = out["jobDefinitionArn"]
    ctx.on_cleanup(lambda: _retire(batch, arn))
    return _shaped(arn, rf"arn:aws[a-z-]*:batch:{re.escape(ctx.region)}:{ctx.account}:"
                        rf"job-definition/{re.escape(name)}:1", "RegisterJobDefinition's ARN")


def _retire(batch, arn: str) -> None:
    """Deregister a definition revision that is still active."""
    found = batch.describe_job_definitions(jobDefinitions=[arn])["jobDefinitions"]
    if found and found[0]["status"] == "ACTIVE":
        batch.deregister_job_definition(jobDefinition=arn)


@tags("axis:negative-delivery", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A one-node multinode-type job pinned to an instance type its environment does not offer is held
    RUNNABLE for JOB_RESOURCE_REQUIREMENT and no instance launches for it over the environment's whole
    life, while a job for the environment's own type gets an instance and succeeds on the same queue.

    Reference: https://docs.aws.amazon.com/batch/latest/userguide/job_stuck_in_runnable_misconfiguration.html
    """
    batch = ctx.client("batch")
    ec2 = ctx.client("ec2")
    ecs = ctx.client("ecs")
    iam = ctx.client("iam")
    ce_name = ctx.unique_name("sim2real-xsvc-mnp-")
    net_tags = [{"Key": "sim2real", "Value": CHECK}, {"Key": "Name", "Value": ce_name}]

    vcpus = ec2.describe_instance_types(InstanceTypes=[_INSTANCE_TYPE])["InstanceTypes"][0][
        "VCpuInfo"]["DefaultVCpus"]
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_INSTANCE_TYPE]}])["InstanceTypeOfferings"]}
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert zones, f"no available zone offers {_INSTANCE_TYPE}; offerings were {sorted(offered)!r}"

    vpc = ec2.create_vpc(CidrBlock=_CIDR, TagSpecifications=[
        {"ResourceType": "vpc", "Tags": net_tags}])["Vpc"]["VpcId"]
    ctx.on_cleanup(_after_dependents(_gone_ok(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound")))
    _shaped(vpc, r"vpc-[0-9a-f]{8,17}", "CreateVpc's VpcId")
    ec2.get_waiter("vpc_available").wait(VpcIds=[vpc], WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    igw = ec2.create_internet_gateway(TagSpecifications=[
        {"ResourceType": "internet-gateway", "Tags": net_tags}])["InternetGateway"]["InternetGatewayId"]
    ctx.on_cleanup(_after_dependents(_gone_ok(
        lambda: ec2.delete_internet_gateway(InternetGatewayId=igw), "InvalidInternetGatewayID.NotFound")))
    _shaped(igw, r"igw-[0-9a-f]{8,17}", "CreateInternetGateway's InternetGatewayId")
    ec2.attach_internet_gateway(InternetGatewayId=igw, VpcId=vpc)
    ctx.on_cleanup(_after_dependents(_gone_ok(
        lambda: ec2.detach_internet_gateway(InternetGatewayId=igw, VpcId=vpc),
        "Gateway.NotAttached", "InvalidInternetGatewayID.NotFound")))
    subnet = ec2.create_subnet(VpcId=vpc, CidrBlock=_SUBNET_CIDR, AvailabilityZone=zones[0],
                               TagSpecifications=[{"ResourceType": "subnet", "Tags": net_tags}]
                               )["Subnet"]["SubnetId"]
    ctx.on_cleanup(_after_dependents(_gone_ok(lambda: ec2.delete_subnet(SubnetId=subnet),
                                              "InvalidSubnetID.NotFound")))
    _shaped(subnet, r"subnet-[0-9a-f]{8,17}", "CreateSubnet's SubnetId")
    ec2.modify_subnet_attribute(SubnetId=subnet, MapPublicIpOnLaunch={"Value": True})
    route_table = ec2.describe_route_tables(Filters=[{"Name": "vpc-id", "Values": [vpc]}])[
        "RouteTables"][0]["RouteTableId"]
    _shaped(route_table, r"rtb-[0-9a-f]{8,17}", "the VPC's main RouteTableId")
    ec2.create_route(RouteTableId=route_table, DestinationCidrBlock="0.0.0.0/0", GatewayId=igw)
    group = ec2.create_security_group(
        GroupName=ce_name, Description="batch instances, egress only", VpcId=vpc,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": net_tags}])["GroupId"]
    ctx.on_cleanup(_after_dependents(_gone_ok(lambda: ec2.delete_security_group(GroupId=group),
                                              "InvalidGroup.NotFound")))
    _shaped(group, r"sg-[0-9a-f]{8,17}", "CreateSecurityGroup's GroupId")

    agent_role = ctx.unique_name("sim2real-xsvc-agent-")
    agent_arn = iam.create_role(RoleName=agent_role, AssumeRolePolicyDocument=json.dumps(_EC2_TRUST),
                                Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(lambda: _drop_role(iam, agent_role, "agent"))
    iam.put_role_policy(RoleName=agent_role, PolicyName="agent", PolicyDocument=_AGENT_POLICY)
    profile_arn = iam.create_instance_profile(
        InstanceProfileName=agent_role, Tags=[{"Key": "sim2real", "Value": CHECK}]
    )["InstanceProfile"]["Arn"]
    ctx.on_cleanup(lambda: _drop_profile(iam, agent_role, agent_role))
    iam.add_role_to_instance_profile(InstanceProfileName=agent_role, RoleName=agent_role)

    service_role = ctx.unique_name("sim2real-xsvc-batchsvc-")
    service_arn = iam.create_role(RoleName=service_role,
                                  AssumeRolePolicyDocument=json.dumps(_BATCH_TRUST),
                                  Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(lambda: _drop_role(iam, service_role, "service"))
    iam.put_role_policy(RoleName=service_role, PolicyName="service",
                        PolicyDocument=_service_policy(agent_arn))
    # IAM exposes no propagation signal: require consecutive clean reads of the profile and role.
    reads = {"clean": 0}

    def settled() -> bool:
        roles = iam.get_instance_profile(InstanceProfileName=agent_role)["InstanceProfile"]["Roles"]
        iam.get_role_policy(RoleName=service_role, PolicyName="service")
        reads["clean"] = reads["clean"] + 1 if [r["RoleName"] for r in roles] == [agent_role] else 0
        return reads["clean"] >= 6
    _until(settled, bool, _PROFILE_SETTLE_S, "instance profile and service role readable")

    created = batch.create_compute_environment(
        computeEnvironmentName=ce_name, type="MANAGED", state="ENABLED", serviceRole=service_arn,
        computeResources={
            "type": "EC2", "allocationStrategy": "BEST_FIT", "minvCpus": 0,
            "desiredvCpus": 0, "maxvCpus": vcpus, "instanceTypes": [_INSTANCE_TYPE],
            "subnets": [subnet], "securityGroupIds": [group], "instanceRole": profile_arn,
            "ec2Configuration": [{"imageType": "ECS_AL2023"}],
            "tags": {"sim2real": CHECK, "sim2real-ce": ce_name},
        },
        tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(lambda: _remove_environment(batch, ec2, ce_name))
    assert re.fullmatch(rf"arn:aws[a-z-]*:batch:{re.escape(ctx.region)}:{ctx.account}:"
                        rf"compute-environment/{re.escape(ce_name)}", created["computeEnvironmentArn"]), (
        f"CreateComputeEnvironment returned ARN of unexpected form {created['computeEnvironmentArn']!r}")
    env = _until(lambda: _environment(batch, ce_name),
                 lambda e: e is not None and e["status"] in ("VALID", "INVALID"),
                 _CE_SETTLE_S, f"environment {ce_name} settled")
    assert env["status"] == "VALID", f"environment settled {env['status']!r}: {env.get('statusReason')!r}"

    queue = ctx.unique_name("sim2real-xsvc-mnpq-")
    batch.create_job_queue(jobQueueName=queue, state="ENABLED", priority=1, tags={"sim2real": CHECK},
                           computeEnvironmentOrder=[{"order": 1, "computeEnvironment": ce_name}])
    ctx.on_cleanup(lambda: _remove_queue(batch, queue))
    settled = _until(lambda: _queue_state(batch, queue),
                     lambda q: q is not None and q["status"] in ("VALID", "INVALID"), _QUEUE_S, "job queue settled")
    assert settled["status"] == "VALID", f"job queue settled {settled['status']!r}: {settled.get('statusReason')!r}"

    fits = _definition(batch, ctx, _INSTANCE_TYPE)
    misfit = _definition(batch, ctx, _OTHER_TYPE)

    control_id = batch.submit_job(jobName="fits", jobQueue=queue, jobDefinition=fits)["jobId"]
    ctx.on_cleanup(lambda: _stop_job(batch, control_id))
    _shaped(control_id, _UUID, "SubmitJob's jobId")
    control = _until(lambda: _job(batch, control_id), lambda j: j["status"] in ("SUCCEEDED", "FAILED"),
                     _JOB_DONE_S, "the job for the environment's own type ended")
    assert control["status"] == "SUCCEEDED", (
        f"the job for {_INSTANCE_TYPE} ended {control['status']!r}: {control.get('statusReason')!r}")
    placed = _node_task_definition(batch, ecs, env["ecsClusterArn"], control_id)
    ctx.on_cleanup(lambda: _drop_task_definition(ecs, placed))
    _shaped(placed, rf"arn:aws[a-z-]*:ecs:{re.escape(ctx.region)}:{ctx.account}:task-definition/[A-Za-z0-9_-]+:[0-9]+",
            "the control node's taskDefinitionArn")
    launched = _every_instance(ec2, ce_name)
    assert launched and set(launched.values()) == {_INSTANCE_TYPE}, (
        f"for the {_INSTANCE_TYPE} job the environment launched {sorted(launched.values())!r}")

    held_id = batch.submit_job(jobName="misfit", jobQueue=queue, jobDefinition=misfit)["jobId"]
    ctx.on_cleanup(lambda: _stop_job(batch, held_id))
    _shaped(held_id, _UUID, "SubmitJob's jobId")
    held = _until(lambda: _job(batch, held_id),
                  lambda j: j["status"] in ("SUCCEEDED", "FAILED")
                  or (j.get("statusReason") or "").split(" - ")[0] == _UNPLACEABLE,
                  _DIAGNOSED_S, f"the {_OTHER_TYPE} job diagnosed as unplaceable")
    assert held["status"] == "RUNNABLE", (
        f"the job for {_OTHER_TYPE} reached {held['status']!r}: {held.get('statusReason')!r}")
    assert held["statusReason"].split(" - ")[0] == _UNPLACEABLE, (
        f"the held job's reason is {held['statusReason']!r}")
    assert "startedAt" not in held and held.get("attempts", []) == [], (
        f"the held job was started: {held.get('startedAt')!r}, attempts {held.get('attempts')!r}")

    def no_late_launch(when: str) -> dict:
        ever = _every_instance(ec2, ce_name)
        assert _OTHER_TYPE not in ever.values(), f"{when} the environment launched {sorted(ever.values())!r}"
        assert set(ever) == set(launched), (
            f"{when} instances changed from {sorted(launched)!r} to {sorted(ever)!r} for a job it cannot place")
        return ever

    no_late_launch("at the diagnosis")

    batch.terminate_job(jobId=held_id, reason="unplaceable")
    ended = _until(lambda: _job(batch, held_id), lambda j: j["status"] in ("SUCCEEDED", "FAILED"),
                   _QUEUE_S, "the held job terminated")
    assert ended["status"] == "FAILED", f"the terminated held job ended {ended['status']!r}"
    no_late_launch("after the held job ended")

    _remove_queue(batch, queue)
    _remove_environment(batch, ec2, ce_name)
    assert _environment(batch, ce_name) is None, "the deleted environment still describes"
    ever = no_late_launch("after the environment's delete")
    states = {i["InstanceId"]: i["State"]["Name"] for r in ec2.describe_instances(
        InstanceIds=sorted(ever))["Reservations"] for i in r["Instances"]}
    assert set(states.values()) == {"terminated"}, f"after the environment's delete its instances are {states!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
