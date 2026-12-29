"""m5d-16xlarge-without-trunking-places-fourteen-awsvpc-tasks-and-rejects-the-fifteenth."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "m5d-16xlarge-without-trunking-places-fourteen-awsvpc-tasks-and-rejects-the-fifteenth"
GROUP = "placement"
SERVICES = ["ecs"]

HOST_TYPE = "m5d.16xlarge"  # large-instance: the guide states this awsvpc task limit for this exact type
TASKS_WITHOUT_TRUNKING = 14
RUN_TASK_MAX_COUNT = 10
ECS_AMI = "/aws/service/ecs/optimized-ami/amazon-linux-2023/recommended/image_id"
IDLE_IMAGE = (
    "public.ecr.aws/amazonlinux/amazonlinux@sha256:"
    "47a249649c57ca32b2d4bd5f46149383d5852610eb2c6230e33ce9c3ab8c8459"
)
NO_ENI_REASON = "RESOURCE:ENI"
NO_ENI_DETAIL = "Instance network interface limit exceeded."
JOIN_DEADLINE_S = 600
TASK_STOP_DEADLINE_S = 180
HOST_GONE_DEADLINE_S = 420
REUSE_DEADLINE_S = 120

AGENT_ACTIONS = [
    "ecs:DeregisterContainerInstance",
    "ecs:DiscoverPollEndpoint",
    "ecs:Poll",
    "ecs:RegisterContainerInstance",
    "ecs:StartTelemetrySession",
    "ecs:SubmitAttachmentStateChanges",
    "ecs:SubmitContainerStateChange",
    "ecs:SubmitTaskStateChange",
    "ecs:UpdateContainerInstancesState",
]
SETTING_ACTIONS = ["ecs:PutAccountSetting", "ecs:DeleteAccountSetting", "ecs:ListAccountSettings"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises; only not-found codes mean gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _until(probe, label: str, limit_s: float):
    """Read ``probe()`` every 2 s until it answers truthy; raise naming ``label`` at the deadline."""
    stop_at = time.monotonic() + limit_s
    while True:
        answer = probe()
        if answer:
            return answer
        if time.monotonic() >= stop_at:
            raise AssertionError(f"waited {limit_s}s for {label}")
        time.sleep(2)


def _labels(kind: str, name: str) -> dict:
    return {"ResourceType": kind,
            "Tags": [{"Key": "Name", "Value": name}, {"Key": "check", "Value": CHECK}]}


def _zone_for_host(ec2) -> str:
    """An available zone of the run's Region that offers the host type."""
    offering = ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [HOST_TYPE]}])["InstanceTypeOfferings"]
    offered = {o["Location"] for o in offering}
    up = ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
    candidates = sorted(z["ZoneName"] for z in up if z["ZoneName"] in offered)
    assert candidates, f"no available zone offers {HOST_TYPE}; offered in {sorted(offered)!r}"
    return candidates[0]


def _subnet_interfaces(ec2, subnet_id: str) -> list:
    return ec2.describe_network_interfaces(
        Filters=[{"Name": "subnet-id", "Values": [subnet_id]}])["NetworkInterfaces"]


def _build_network(ctx, ec2, name: str) -> tuple[str, str]:
    """A VPC of its own with one public subnet; returns (subnet id, security group id)."""
    vpc_id = ec2.create_vpc(CidrBlock="10.83.0.0/16",
                            TagSpecifications=[_labels("vpc", name)])["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    ec2.get_waiter("vpc_available").wait(VpcIds=[vpc_id], WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    gw_id = ec2.create_internet_gateway(
        TagSpecifications=[_labels("internet-gateway", name)])["InternetGateway"]["InternetGatewayId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_internet_gateway(InternetGatewayId=gw_id),
                             "InvalidInternetGatewayID.NotFound"))
    ec2.attach_internet_gateway(InternetGatewayId=gw_id, VpcId=vpc_id)
    ctx.on_cleanup(_teardown(
        lambda: ec2.detach_internet_gateway(InternetGatewayId=gw_id, VpcId=vpc_id),
        "Gateway.NotAttached", "InvalidInternetGatewayID.NotFound"))

    subnet_id = ec2.create_subnet(
        VpcId=vpc_id, CidrBlock="10.83.4.0/24", AvailabilityZone=_zone_for_host(ec2),
        TagSpecifications=[_labels("subnet", name)])["Subnet"]["SubnetId"]

    ctx.on_cleanup(_teardown(lambda: ec2.delete_subnet(SubnetId=subnet_id), "InvalidSubnetID.NotFound"))

    table_id = ec2.create_route_table(
        VpcId=vpc_id, TagSpecifications=[_labels("route-table", name)])["RouteTable"]["RouteTableId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_route_table(RouteTableId=table_id),
                             "InvalidRouteTableID.NotFound"))
    ec2.create_route(RouteTableId=table_id, DestinationCidrBlock="0.0.0.0/0", GatewayId=gw_id)
    link_id = ec2.associate_route_table(RouteTableId=table_id, SubnetId=subnet_id)["AssociationId"]
    ctx.on_cleanup(_teardown(lambda: ec2.disassociate_route_table(AssociationId=link_id),
                             "InvalidAssociationID.NotFound"))

    group_id = ec2.create_security_group(
        GroupName=name, Description="awsvpc tasks, egress only", VpcId=vpc_id,
        TagSpecifications=[_labels("security-group", name)])["GroupId"]
    def _drop_group() -> None:
        # ECS removes a task's interface shortly after the task stops; the group is free after that.
        _until(lambda: not _subnet_interfaces(ec2, subnet_id), "task interfaces to be released",
               HOST_GONE_DEADLINE_S)
        ec2.delete_security_group(GroupId=group_id)

    ctx.on_cleanup(_teardown(_drop_group, "InvalidGroup.NotFound"))
    return subnet_id, group_id


def _host_role(ctx, iam, name: str) -> str:
    """A role the container agent runs as, with an inline policy, inside a same-named profile.

    The account's own principals may also assume it, so the role can set its own ECS settings.
    """
    trust = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"}, "Action": "sts:AssumeRole"},
        {"Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
         "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "check", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:aws:iam::{ctx.account}:role/{re.escape(name)}", role_arn), (
        f"CreateRole returned an ARN not of the form arn:aws:iam::<account>:role/<name> ({len(role_arn)} characters)")
    agent = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": AGENT_ACTIONS, "Resource": "*"},
        {"Effect": "Allow", "Action": SETTING_ACTIONS, "Resource": "*"}]}
    iam.put_role_policy(RoleName=name, PolicyName="container-agent", PolicyDocument=json.dumps(agent))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="container-agent"), "NoSuchEntity"))
    iam.create_instance_profile(InstanceProfileName=name, Tags=[{"Key": "check", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: iam.delete_instance_profile(InstanceProfileName=name),
                             "NoSuchEntity"))
    iam.add_role_to_instance_profile(InstanceProfileName=name, RoleName=name)
    ctx.on_cleanup(_teardown(
        lambda: iam.remove_role_from_instance_profile(InstanceProfileName=name, RoleName=name),
        "NoSuchEntity"))
    return role_arn


def _pin_trunking_off(ctx, role_arn: str):
    """As the host role, set its own awsvpcTrunking to disabled, undo that in cleanup and return
    the role's ECS client.

    Only the root user may set another principal's value, so the role sets its own; a new trust
    policy, inline policy or session is refused until it propagates, and only those refusals retry.
    """
    sts = ctx.client("sts")
    for attempt in range(8):
        try:
            keys = sts.assume_role(RoleArn=role_arn, RoleSessionName="settings",
                                   DurationSeconds=3600)["Credentials"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied":
                raise
            time.sleep(min(2 ** attempt, 20))
    else:
        raise AssertionError("AssumeRole kept refusing the new host role")
    as_role = ctx.client("ecs", creds={"aws_access_key_id": keys["AccessKeyId"],
                                       "aws_secret_access_key": keys["SecretAccessKey"],
                                       "aws_session_token": keys["SessionToken"]})
    for attempt in range(8):
        try:
            got = as_role.put_account_setting(name="awsvpcTrunking", value="disabled")["setting"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in ("AccessDeniedException", "UnrecognizedClientException"):
                raise
            time.sleep(min(2 ** attempt, 20))
    else:
        raise AssertionError("PutAccountSetting kept refusing the host role's own session")
    ctx.on_cleanup(lambda: as_role.delete_account_setting(name="awsvpcTrunking"))
    assert (got["name"], got["value"], got["principalArn"]) == ("awsvpcTrunking", "disabled", role_arn), (
        f"PutAccountSetting as the host role set {got['name']!r}={got['value']!r}; expected "
        "awsvpcTrunking=disabled on the host role itself")
    return as_role


def _role_trunking(as_role) -> list:
    """The effective awsvpcTrunking the host role reads for itself."""
    got = as_role.list_account_settings(name="awsvpcTrunking", effectiveSettings=True)["settings"]
    return [(g["name"], g["value"]) for g in got]


def _start_host(ec2, image_id: str, subnet_id: str, group_id: str, name: str, cluster: str) -> str:
    """Launch the container instance; a new instance profile is refused until IAM propagates it."""
    boot = f"#!/bin/bash\necho ECS_CLUSTER={cluster} >> /etc/ecs/ecs.config\n"
    for attempt in range(8):
        try:
            return ec2.run_instances(
                ImageId=image_id, InstanceType=HOST_TYPE, MinCount=1, MaxCount=1,
                IamInstanceProfile={"Name": name}, UserData=boot,
                MetadataOptions={"HttpTokens": "required"},
                NetworkInterfaces=[{"DeviceIndex": 0, "SubnetId": subnet_id, "Groups": [group_id],
                                    "AssociatePublicIpAddress": True}],
                TagSpecifications=[_labels("instance", name), _labels("volume", name)],
            )["Instances"][0]["InstanceId"]
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidParameterValue" or "iam instance profile" not in err["Message"].lower():
                raise
            time.sleep(min(2 ** attempt, 20))
    raise AssertionError("RunInstances kept refusing the new instance profile")


def _retire_host(ec2, ecs, cluster: str, instance_id: str) -> None:
    """Deregister the container instance, terminate it and wait until EC2 reports it terminated."""
    for arn in ecs.list_container_instances(cluster=cluster)["containerInstanceArns"]:
        ecs.deregister_container_instance(cluster=cluster, containerInstance=arn, force=True)
    ec2.terminate_instances(InstanceIds=[instance_id])
    ec2.get_waiter("instance_terminated").wait(
        InstanceIds=[instance_id], WaiterConfig={"Delay": 2, "MaxAttempts": HOST_GONE_DEADLINE_S // 2})


def _stop_tasks(ecs, cluster: str, task_arns: list) -> None:
    """Stop every task started here and wait until each reads STOPPED."""
    pending = list(dict.fromkeys(task_arns))
    for arn in pending:
        ecs.stop_task(cluster=cluster, task=arn, reason="teardown")
    for start in range(0, len(pending), 100):
        batch = pending[start:start + 100]
        _until(lambda b=batch: all(t["lastStatus"] == "STOPPED"
                                   for t in ecs.describe_tasks(cluster=cluster, tasks=b)["tasks"]),
               "the started tasks to stop", TASK_STOP_DEADLINE_S)


def _tail_id(arn: str) -> str:
    return arn.rsplit("/", 1)[-1]


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:data-plane",
      "plane:data", "dp:api", "resource:account-singleton:ecs-account-settings")
def run(ctx) -> None:
    """An m5d.16xlarge container instance whose role sets awsvpcTrunking disabled holds 14 awsvpc
    tasks: the 15th is refused as RESOURCE:ENI on that instance, and a stopped task frees one slot.

    Reference: https://docs.aws.amazon.com/AmazonECS/latest/developerguide/eni-trunking-supported-instance-types.html
    Reference: https://docs.aws.amazon.com/AmazonECS/latest/developerguide/container-instance-eni.html
    """
    ecs, ec2, iam, ssm = ctx.client("ecs"), ctx.client("ec2"), ctx.client("iam"), ctx.client("ssm")
    name = ctx.unique_name()

    interfaces = ec2.describe_instance_types(
        InstanceTypes=[HOST_TYPE])["InstanceTypes"][0]["NetworkInfo"]["MaximumNetworkInterfaces"]
    assert interfaces == TASKS_WITHOUT_TRUNKING + 1, (
        f"EC2 reports {interfaces} interfaces for {HOST_TYPE}, expected {TASKS_WITHOUT_TRUNKING + 1}: "
        "the primary interface plus one per awsvpc task")

    role_arn = _host_role(ctx, iam, name)
    values = _role_trunking(_pin_trunking_off(ctx, role_arn))
    assert values == [("awsvpcTrunking", "disabled")], (
        f"the host role's effective awsvpcTrunking reads {values!r}, expected disabled")

    subnet_id, group_id = _build_network(ctx, ec2, name)

    cluster_arn = ecs.create_cluster(
        clusterName=name, tags=[{"key": "check", "value": CHECK}])["cluster"]["clusterArn"]
    ctx.on_cleanup(_teardown(lambda: ecs.delete_cluster(cluster=cluster_arn), "ClusterNotFoundException"))
    assert cluster_arn == f"arn:aws:ecs:{ctx.region}:{ctx.account}:cluster/{name}", (
        f"CreateCluster returned an ARN not of the form arn:aws:ecs:<region>:<account>:cluster/<name>: "
        f"({len(cluster_arn)} characters)")

    revision = ecs.register_task_definition(
        family=name, networkMode="awsvpc", requiresCompatibilities=["EC2"],
        containerDefinitions=[{"name": "hold", "image": IDLE_IMAGE, "essential": True,
                               "cpu": 32, "memory": 64, "stopTimeout": 2,
                               "command": ["sleep", "1200"]}],
        tags=[{"key": "check", "value": CHECK}],
    )["taskDefinition"]["taskDefinitionArn"]

    def _forget_revision(arn=revision) -> None:
        ecs.deregister_task_definition(taskDefinition=arn)
        ecs.delete_task_definitions(taskDefinitions=[arn])

    ctx.on_cleanup(_forget_revision)

    image_id = ssm.get_parameter(Name=ECS_AMI)["Parameter"]["Value"]
    instance_id = _start_host(ec2, image_id, subnet_id, group_id, name, cluster_arn)
    ctx.on_cleanup(lambda iid=instance_id: _retire_host(ec2, ecs, cluster_arn, iid))
    assert re.fullmatch(r"i-[0-9a-f]{8,17}", instance_id), (
        f"RunInstances returned an instance id not of the form i-<hex> ({len(instance_id)} characters)")

    host_arn = _until(lambda: ecs.list_container_instances(
        cluster=cluster_arn, status="ACTIVE")["containerInstanceArns"],
        "the instance to join the cluster", JOIN_DEADLINE_S)[0]
    assert re.fullmatch(
        rf"arn:aws:ecs:{ctx.region}:{ctx.account}:container-instance/{re.escape(name)}/[0-9a-f]{{32}}",
        host_arn), (
        "ListContainerInstances named an ARN not of the form "
        f"arn:aws:ecs:<region>:<account>:container-instance/<cluster>/<32 hex> ({len(host_arn)} characters)")
    joined = ecs.describe_container_instances(
        cluster=cluster_arn, containerInstances=[host_arn])["containerInstances"][0]
    assert joined["ec2InstanceId"] == instance_id, (
        f"the cluster's container instance runs on another EC2 instance: {joined['ec2InstanceId']!r}")
    assert joined.get("attachments", []) == [], (
        f"the container instance carries attachments {joined.get('attachments')!r}; "
        "a host without trunking has no trunk interface")
    host_id = _tail_id(host_arn)

    started: list = []
    ctx.on_cleanup(lambda: _stop_tasks(ecs, cluster_arn, started))

    def place(count: int) -> dict:
        answer = ecs.run_task(
            cluster=cluster_arn, taskDefinition=revision, count=count, launchType="EC2",
            networkConfiguration={"awsvpcConfiguration": {
                "subnets": [subnet_id], "securityGroups": [group_id]}},
            tags=[{"key": "check", "value": CHECK}])
        started.extend(t["taskArn"] for t in answer["tasks"])
        return answer

    def refusals(answer: dict) -> list:
        return [(_tail_id(f.get("arn", "")), f.get("reason"), f.get("detail")) for f in answer["failures"]]

    first = place(RUN_TASK_MAX_COUNT)
    assert len(first["tasks"]) == RUN_TASK_MAX_COUNT and first["failures"] == [], (
        f"RunTask count={RUN_TASK_MAX_COUNT} on an empty host placed {len(first['tasks'])} and "
        f"refused {refusals(first)!r}; expected all {RUN_TASK_MAX_COUNT} placed")

    rest = TASKS_WITHOUT_TRUNKING - RUN_TASK_MAX_COUNT
    second = place(rest + 1)
    assert len(second["tasks"]) == rest, (
        f"RunTask count={rest + 1} after {RUN_TASK_MAX_COUNT} placed {len(second['tasks'])}, "
        f"expected {rest} to reach the limit of {TASKS_WITHOUT_TRUNKING}; refused {refusals(second)!r}")
    assert refusals(second) == [(host_id, NO_ENI_REASON, NO_ENI_DETAIL)], (
        f"the task past the limit was refused with {refusals(second)!r}, expected one "
        f"{NO_ENI_REASON} failure naming the container instance")

    placed = [t["taskArn"] for t in first["tasks"] + second["tasks"]]
    hosts = {t["containerInstanceArn"] for t in first["tasks"] + second["tasks"]}
    assert hosts == {host_arn}, f"placed tasks name {len(hosts)} hosts, expected the one instance"

    def on_host() -> list:
        return sorted(ecs.list_tasks(cluster=cluster_arn, containerInstance=host_arn)["taskArns"])

    _until(lambda: on_host() == sorted(placed), "ListTasks to name the placed tasks", 60)
    described = ecs.describe_tasks(cluster=cluster_arn, tasks=placed[:100])["tasks"]
    kinds = sorted(a["type"] for t in described for a in t.get("attachments", []))
    assert kinds == ["ElasticNetworkInterface"] * TASKS_WITHOUT_TRUNKING, (
        f"the {len(placed)} placed tasks carry attachments {kinds!r}, expected one interface each")

    _stop_tasks(ecs, cluster_arn, [placed[0]])
    # ECS detaches the stopped task's interface shortly after STOPPED; only that refusal is retried.
    stop_at, pause = time.monotonic() + REUSE_DEADLINE_S, 2.0
    while True:
        reuse = place(1)
        only_eni = bool(reuse["failures"]) and all(f.get("reason") == NO_ENI_REASON
                                                   for f in reuse["failures"])
        if reuse["tasks"] or not only_eni or time.monotonic() >= stop_at:
            break
        time.sleep(pause)
        pause = min(pause * 2, 16.0)
    assert len(reuse["tasks"]) == 1 and reuse["failures"] == [], (
        f"after one task stopped RunTask placed {len(reuse['tasks'])} and refused "
        f"{refusals(reuse)!r}; expected the freed interface to take one task")
    assert reuse["tasks"][0]["containerInstanceArn"] == host_arn, (
        "the replacement task did not land on the container instance whose interface was freed")

    full = place(1)
    assert full["tasks"] == [] and refusals(full) == [(host_id, NO_ENI_REASON, NO_ENI_DETAIL)], (
        f"with {TASKS_WITHOUT_TRUNKING} tasks again a further RunTask placed {len(full['tasks'])} and "
        f"refused {refusals(full)!r}; expected one {NO_ENI_REASON} refusal")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
