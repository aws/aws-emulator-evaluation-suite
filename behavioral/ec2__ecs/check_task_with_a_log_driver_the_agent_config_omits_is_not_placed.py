"""task-with-a-log-driver-the-agent-config-omits-is-not-placed."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "task-with-a-log-driver-the-agent-config-omits-is-not-placed"
GROUP = "placement"
SERVICES = ["ec2", "ecs"]

# An AWS-published Amazon Linux image, pinned by digest.
_IMAGE = (
    "public.ecr.aws/amazonlinux/amazonlinux@sha256:"
    "47a249649c57ca32b2d4bd5f46149383d5852610eb2c6230e33ce9c3ab8c8459"
)
_TYPE = "t3.micro"
_AMI_PARAMETER = "/aws/service/ecs/optimized-ami/amazon-linux-2023/recommended/image_id"
# The calls the container agent makes to join the cluster and report task state.
_AGENT_ACTIONS = [
    "ecs:RegisterContainerInstance", "ecs:DeregisterContainerInstance", "ecs:DiscoverPollEndpoint",
    "ecs:Poll", "ecs:StartTelemetrySession", "ecs:Submit*", "ecs:UpdateContainerInstancesState",
]
# The only log drivers the agent is told to register.
_DRIVERS = ["json-file", "awslogs"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises unless the resource is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _poll(ctx, read, done, what: str, cap_s: float):
    """Read until ``done(value)``, bounded by ``cap_s`` and the runner's time; raise otherwise."""
    left = ctx.time_left()
    left = 1700.0 if left is None else left
    deadline = time.monotonic() + max(5.0, min(cap_s, left - 90.0))
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: not reached within {cap_s:.0f}s, last read {value!r}")
        time.sleep(2)


def _agent_profile(ctx, iam, name: str) -> None:
    """An instance profile whose role lets the container agent register and report."""
    trust = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"}, "Action": "sts:AssumeRole"}]}
    iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                    Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="container-agent", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": _AGENT_ACTIONS, "Resource": "*"}]}))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="container-agent"),
                             "NoSuchEntity"))
    iam.create_instance_profile(InstanceProfileName=name, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: iam.delete_instance_profile(InstanceProfileName=name), "NoSuchEntity"))
    iam.add_role_to_instance_profile(InstanceProfileName=name, RoleName=name)
    ctx.on_cleanup(_teardown(lambda: iam.remove_role_from_instance_profile(
        InstanceProfileName=name, RoleName=name), "NoSuchEntity"))


def _launch(ctx, ec2, ecs, ssm, name: str, subnet: str, group: str) -> str:
    """Launch one ECS-optimized instance into cluster ``name``; its teardown also deregisters it."""
    ami = ssm.get_parameter(Name=_AMI_PARAMETER)["Parameter"]["Value"]
    user_data = (
        "#!/bin/bash\n"
        f"echo ECS_CLUSTER={name} >> /etc/ecs/ecs.config\n"
        f"echo 'ECS_AVAILABLE_LOGGING_DRIVERS={json.dumps(_DRIVERS)}' >> /etc/ecs/ecs.config\n"
    )
    for attempt in range(10):
        try:
            instance_id = ec2.run_instances(
                ImageId=ami, InstanceType=_TYPE, MinCount=1, MaxCount=1, SubnetId=subnet,
                SecurityGroupIds=[group], IamInstanceProfile={"Name": name}, UserData=user_data,
                MetadataOptions={"HttpTokens": "required"},
                TagSpecifications=[
                    {"ResourceType": "instance", "Tags": [{"Key": "sim2real", "Value": CHECK},
                                                          {"Key": "Name", "Value": name}]},
                    {"ResourceType": "volume", "Tags": [{"Key": "sim2real", "Value": CHECK}]},
                ],
            )["Instances"][0]["InstanceId"]
            break
        except ClientError as exc:
            # A new instance profile is not usable by EC2 until IAM has propagated it.
            if exc.response["Error"]["Code"] != "InvalidParameterValue" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 20))

    def _terminate(iid=instance_id) -> None:
        for arn in ecs.list_container_instances(cluster=name)["containerInstanceArns"]:
            ecs.deregister_container_instance(cluster=name, containerInstance=arn, force=True)
        ec2.terminate_instances(InstanceIds=[iid])
        ec2.get_waiter("instance_terminated").wait(
            InstanceIds=[iid], WaiterConfig={"Delay": 2, "MaxAttempts": 225})

    ctx.on_cleanup(_teardown(_terminate, "InvalidInstanceID.NotFound"))
    assert re.fullmatch(r"i-[0-9a-f]{8,17}", instance_id), f"RunInstances returned id {instance_id!r}"
    return instance_id


def _register(ctx, ecs, family: str, driver: str) -> dict:
    td = ecs.register_task_definition(
        family=family, networkMode="bridge", requiresCompatibilities=["EC2"],
        containerDefinitions=[{
            "name": "app", "image": _IMAGE, "memory": 64, "essential": True,
            "command": ["sh", "-c", "sleep 600"],
            "logConfiguration": {"logDriver": driver},
        }],
        tags=[{"key": "sim2real", "value": CHECK}],
    )["taskDefinition"]
    arn = td["taskDefinitionArn"]
    ctx.on_cleanup(_teardown(lambda: (ecs.deregister_task_definition(taskDefinition=arn),
                                      ecs.delete_task_definitions(taskDefinitions=[arn])),
                             "ClientException"))
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:ecs:{re.escape(ctx.region)}:{ctx.account}:task-definition/{re.escape(family)}:\d+",
        arn), f"RegisterTaskDefinition returned ARN {arn!r}"
    return td


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Of the Docker log drivers, an instance registers only those ECS_AVAILABLE_LOGGING_DRIVERS lists
    (the agent adds awsfirelens itself), so a task using another driver is not placed there
    (ATTRIBUTE) while a task using a listed one runs.

    Reference: https://docs.aws.amazon.com/AmazonECS/latest/developerguide/ecs-agent-config.html
    """
    ec2 = ctx.client("ec2")
    ecs = ctx.client("ecs")
    iam = ctx.client("iam")
    ssm = ctx.client("ssm")
    name = ctx.unique_name("sim2real-xsvc-logdrv-")
    net = ctx.network()
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_TYPE]}])["InstanceTypeOfferings"]}
    zones = [z for z in net.availability_zones if z in offered]
    assert zones, f"no zone of the network offers {_TYPE}: offered {sorted(offered)!r}"

    _agent_profile(ctx, iam, name)
    group = ec2.create_security_group(
        GroupName=name, Description="sim2real container instance, no ingress", VpcId=net.vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": [{"Key": "sim2real", "Value": CHECK}]}],
    )["GroupId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_security_group(GroupId=group), "InvalidGroup.NotFound"))
    assert re.fullmatch(r"sg-[0-9a-f]{8,17}", group), f"CreateSecurityGroup returned GroupId {group!r}"
    ecs.create_cluster(clusterName=name, tags=[{"key": "sim2real", "value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: ecs.delete_cluster(cluster=name), "ClusterNotFoundException"))

    instance_id = _launch(ctx, ec2, ecs, ssm, name, net.subnets[zones[0]], group)
    arns = _poll(ctx, lambda: ecs.list_container_instances(cluster=name)["containerInstanceArns"],
                 bool, "the instance joined the cluster", 600)
    assert len(arns) == 1, f"one instance was launched, the cluster lists {len(arns)}"
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:ecs:{re.escape(ctx.region)}:{ctx.account}:container-instance/{re.escape(name)}/[0-9a-f]{{32}}",
        arns[0]), f"ListContainerInstances returned ARN {arns[0]!r}"
    instance = ecs.describe_container_instances(cluster=name, containerInstances=arns)["containerInstances"][0]
    assert instance["ec2InstanceId"] == instance_id, (
        f"the container instance maps to {instance['ec2InstanceId']!r}, not the launched instance"
    )
    prefix = "com.amazonaws.ecs.capability.logging-driver."
    drivers = {a["name"][len(prefix):] for a in instance["attributes"] if a["name"].startswith(prefix)}
    assert drivers - {"awsfirelens"} == set(_DRIVERS), (
        f"the config lists log drivers {sorted(_DRIVERS)!r}, the instance registered {sorted(drivers)!r}"
    )

    syslog_td = _register(ctx, ecs, f"{name}-syslog", "syslog")
    wanted = f"{prefix}syslog"
    required = {a["name"] for a in syslog_td.get("requiresAttributes", [])}
    assert wanted in required, f"a syslog container did not require {wanted!r}; required {sorted(required)!r}"
    json_td = _register(ctx, ecs, f"{name}-json", "json-file")
    json_required = {a["name"] for a in json_td.get("requiresAttributes", [])}
    assert f"{prefix}json-file" in json_required, f"a json-file container requires {sorted(json_required)!r}"

    refused = ecs.run_task(cluster=name, taskDefinition=syslog_td["taskDefinitionArn"], count=1,
                           launchType="EC2")
    assert refused["tasks"] == [], f"a syslog task was placed: {refused['tasks']!r}"
    failures = [(f.get("reason"), f.get("detail")) for f in refused["failures"]]
    assert failures == [("ATTRIBUTE", f"Container instance lacks required attribute {wanted}.")], (
        f"RunTask reported {refused['failures']!r}"
    )
    # The failure names the instance by its short ARN; the instance's own ARN may carry the cluster.
    failed_id = refused["failures"][0]["arn"].rsplit("/", 1)[-1]
    assert failed_id == instance["containerInstanceArn"].rsplit("/", 1)[-1], (
        "the failure names a container instance other than the cluster's only one"
    )
    pending = ecs.list_tasks(cluster=name, family=f"{name}-syslog")["taskArns"]
    assert pending == [], f"the refused family has tasks in the cluster: {len(pending)}"

    placed = ecs.run_task(cluster=name, taskDefinition=json_td["taskDefinitionArn"], count=1,
                          launchType="EC2")
    assert placed["failures"] == [], f"the json-file task was refused: {placed['failures']!r}"
    assert len(placed["tasks"]) == 1, f"RunTask started {len(placed['tasks'])} json-file tasks"
    task_arn = placed["tasks"][0]["taskArn"]
    ctx.on_cleanup(_teardown(lambda: ecs.stop_task(cluster=name, task=task_arn, reason="sim2real"),
                             "InvalidParameterException"))
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:ecs:{re.escape(ctx.region)}:{ctx.account}:task/{re.escape(name)}/[0-9a-f]{{32}}",
        task_arn), f"RunTask returned task ARN {task_arn!r}"
    task = _poll(ctx, lambda: ecs.describe_tasks(cluster=name, tasks=[task_arn])["tasks"][0],
                 lambda t: t["lastStatus"] in ("RUNNING", "STOPPED"), "the json-file task ran", 600)
    assert task["lastStatus"] == "RUNNING", f"the json-file task stopped: {task.get('stoppedReason')!r}"
    assert task["containerInstanceArn"] == instance["containerInstanceArn"], (
        "the json-file task ran on another container instance"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
