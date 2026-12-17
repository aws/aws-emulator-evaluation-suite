"""managed-instances-submit-command-override-reflected-in-described-job."""

from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "managed-instances-submit-command-override-reflected-in-described-job"
GROUP = "managed-instances-jobs"
SERVICES = ["batch"]

_TAG_KEY = "sim2real"
_TAG_VALUE = "mi-command-override"
_INSTANCE_TYPE = "m6i.large"
_LIVE_STATES = ["pending", "running", "stopping", "stopped", "shutting-down"]
_JOB_ID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
_PROVISION_BUDGET_S = 600
_DRAIN_BUDGET_S = 900


def _budget(ctx, want_s: float, floor_s: float = 30.0) -> float:
    """The wait to allow: ``want_s`` capped by the time the runner leaves, never under ``floor_s``."""
    left = ctx.time_left()
    if left is None:
        return want_s
    return max(floor_s, min(want_s, left - 20.0))


def _poll(read, done, what: str, budget_s: float, interval_s: float = 2.0):
    """Read until ``done(value)`` holds; raise naming ``what`` and the last value on timeout."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() >= deadline:
            raise AssertionError(f"{what} not reached within {budget_s:.0f}s; last read {value!r}")
        time.sleep(interval_s)


def _ignore_missing(fn, *codes: str) -> None:
    """Run a delete; only the resource's own not-found codes mean it is already gone."""
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in codes:
            raise


def _tag_spec(kind: str, name: str) -> list:
    return [{"ResourceType": kind, "Tags": [{"Key": _TAG_KEY, "Value": _TAG_VALUE},
                                             {"Key": "Name", "Value": name}]}]


def _live_instances(ec2, subnet_id: str) -> list:
    pages = ec2.get_paginator("describe_instances").paginate(
        Filters=[{"Name": "subnet-id", "Values": [subnet_id]},
                 {"Name": "instance-state-name", "Values": _LIVE_STATES}])
    return [i["InstanceId"] for p in pages for r in p["Reservations"] for i in r["Instances"]]


def _ce(bat, name: str):
    found = bat.describe_compute_environments(computeEnvironments=[name])["computeEnvironments"]
    return found[0] if found else None


def _queue(bat, name: str):
    found = bat.describe_job_queues(jobQueues=[name])["jobQueues"]
    return found[0] if found else None


def _remove_queue(ctx, bat, name: str) -> None:
    """Disable, delete and wait until the job queue no longer describes."""
    q = _queue(bat, name)
    if q is None or q["status"] == "DELETED":
        return
    if q["state"] != "DISABLED":
        _poll(lambda: _queue(bat, name),
              lambda v: v is not None and v["status"] in ("VALID", "INVALID"),
              f"job queue {name} settled", _budget(ctx, 120))
        bat.update_job_queue(jobQueue=name, state="DISABLED")
    _poll(lambda: _queue(bat, name),
          lambda v: v is not None and v["status"] in ("VALID", "INVALID"),
          f"job queue {name} disabled", _budget(ctx, 120))
    bat.delete_job_queue(jobQueue=name)
    _poll(lambda: _queue(bat, name), lambda v: v is None or v["status"] == "DELETED",
          f"job queue {name} deleted", _budget(ctx, 300))


def _remove_ce(ctx, bat, ec2, name: str, subnet_id: str) -> None:
    """Disable and delete the compute environment, then wait until it and its instances are gone."""
    ce = _ce(bat, name)
    if ce is None or ce["status"] == "DELETED":
        return
    settled = ("VALID", "INVALID")
    if ce["state"] != "DISABLED":
        _poll(lambda: _ce(bat, name), lambda v: v is not None and v["status"] in settled,
              f"compute environment {name} settled", _budget(ctx, 300))
        bat.update_compute_environment(computeEnvironment=name, state="DISABLED")
    _poll(lambda: _ce(bat, name), lambda v: v is not None and v["status"] in settled,
          f"compute environment {name} disabled", _budget(ctx, 300))
    bat.delete_compute_environment(computeEnvironment=name)
    _poll(lambda: _ce(bat, name), lambda v: v is None or v["status"] == "DELETED",
          f"compute environment {name} deleted", _budget(ctx, _DRAIN_BUDGET_S))
    _poll(lambda: _live_instances(ec2, subnet_id), lambda v: not v,
          "managed instances in the subnet terminated", _budget(ctx, _DRAIN_BUDGET_S))


def _network(ctx, ec2) -> tuple[str, str]:
    """An own VPC with one public subnet (IGW egress only) and an ingress-free security group."""
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_INSTANCE_TYPE]}])["InstanceTypeOfferings"]}
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert zones, f"no available zone offers {_INSTANCE_TYPE!r}; offerings were {sorted(offered)!r}"
    name = ctx.unique_name("sim2real-behav-mi-net-")
    vpc_id = ec2.create_vpc(CidrBlock="10.71.0.0/16",
                            TagSpecifications=_tag_spec("vpc", name))["Vpc"]["VpcId"]
    state = {"subnet": None, "igw": None, "rtb": None, "sg": None}

    def teardown() -> None:
        if state["subnet"]:
            left = _live_instances(ec2, state["subnet"])
            if left:
                raise AssertionError(f"instances {left!r} still run in the subnet; network kept")
            _poll(lambda: ec2.describe_network_interfaces(Filters=[
                {"Name": "subnet-id", "Values": [state["subnet"]]}])["NetworkInterfaces"],
                lambda v: not v, "network interfaces released from the subnet", _budget(ctx, 300))
        if state["sg"]:
            _ignore_missing(lambda: ec2.delete_security_group(GroupId=state["sg"]),
                            "InvalidGroup.NotFound")
        if state["subnet"]:
            _ignore_missing(lambda: ec2.delete_subnet(SubnetId=state["subnet"]),
                            "InvalidSubnetID.NotFound")
        if state["rtb"]:
            _ignore_missing(lambda: ec2.delete_route_table(RouteTableId=state["rtb"]),
                            "InvalidRouteTableID.NotFound")
        if state["igw"]:
            _ignore_missing(lambda: ec2.detach_internet_gateway(
                InternetGatewayId=state["igw"], VpcId=vpc_id),
                "Gateway.NotAttached", "InvalidInternetGatewayID.NotFound")
            _ignore_missing(lambda: ec2.delete_internet_gateway(InternetGatewayId=state["igw"]),
                            "InvalidInternetGatewayID.NotFound")
        _ignore_missing(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound")

    ctx.on_cleanup(teardown)
    state["igw"] = ec2.create_internet_gateway(
        TagSpecifications=_tag_spec("internet-gateway", name))["InternetGateway"]["InternetGatewayId"]
    ec2.attach_internet_gateway(InternetGatewayId=state["igw"], VpcId=vpc_id)
    state["subnet"] = ec2.create_subnet(
        VpcId=vpc_id, CidrBlock="10.71.1.0/24", AvailabilityZone=zones[0],
        TagSpecifications=_tag_spec("subnet", name))["Subnet"]["SubnetId"]
    ec2.modify_subnet_attribute(SubnetId=state["subnet"], MapPublicIpOnLaunch={"Value": True})
    state["rtb"] = ec2.create_route_table(
        VpcId=vpc_id, TagSpecifications=_tag_spec("route-table", name))["RouteTable"]["RouteTableId"]
    ec2.create_route(RouteTableId=state["rtb"], DestinationCidrBlock="0.0.0.0/0",
                     GatewayId=state["igw"])
    ec2.associate_route_table(RouteTableId=state["rtb"], SubnetId=state["subnet"])
    state["sg"] = ec2.create_security_group(
        GroupName=name, Description="managed instances, no inbound rules", VpcId=vpc_id,
        TagSpecifications=_tag_spec("security-group", name))["GroupId"]
    return state["subnet"], state["sg"]


def _role(ctx, iam, prefix: str, service: str, policy: dict) -> tuple[str, str]:
    """A role trusted by ``service`` carrying one inline policy; returns (name, arn)."""
    name = ctx.unique_name(prefix)
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": service}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": _TAG_KEY, "Value": _TAG_VALUE}])["Role"]["Arn"]

    def teardown(n=name) -> None:
        _ignore_missing(lambda: iam.delete_role_policy(RoleName=n, PolicyName="inline"),
                        "NoSuchEntity")
        _ignore_missing(lambda: iam.delete_role(RoleName=n), "NoSuchEntity")

    ctx.on_cleanup(teardown)
    iam.put_role_policy(RoleName=name, PolicyName="inline", PolicyDocument=json.dumps(policy))
    return name, arn


def _instance_profile(ctx, iam, role_name: str) -> str:
    name = ctx.unique_name("sim2real-behav-mi-prof-")
    arn = iam.create_instance_profile(
        InstanceProfileName=name, Tags=[{"Key": _TAG_KEY, "Value": _TAG_VALUE}]
    )["InstanceProfile"]["Arn"]

    def teardown(n=name) -> None:
        _ignore_missing(lambda: iam.remove_role_from_instance_profile(
            InstanceProfileName=n, RoleName=role_name), "NoSuchEntity")
        _ignore_missing(lambda: iam.delete_instance_profile(InstanceProfileName=n), "NoSuchEntity")

    ctx.on_cleanup(teardown)
    iam.add_role_to_instance_profile(InstanceProfileName=name, RoleName=role_name)
    return arn


def _infrastructure_policy(instance_role_arn: str) -> dict:
    """The EC2 permissions ECS needs to launch and tag managed instances for the capacity provider."""
    managed = {"aws:RequestTag/AmazonECSManaged": "true"}
    return {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": ["ec2:CreateLaunchTemplate"],
         "Resource": "arn:aws:ec2:*:*:launch-template/*",
         "Condition": {"StringEquals": managed}},
        {"Effect": "Allow", "Action": ["ec2:CreateLaunchTemplateVersion", "ec2:ModifyLaunchTemplate"],
         "Resource": "arn:aws:ec2:*:*:launch-template/*",
         "Condition": {"StringEquals": {"ec2:ManagedResourceOperator": "ecs.amazonaws.com"}}},
        {"Effect": "Allow", "Action": ["ec2:CreateFleet", "ec2:RunInstances"],
         "Resource": ["arn:aws:ec2:*:*:fleet/*", "arn:aws:ec2:*:*:instance/*",
                      "arn:aws:ec2:*:*:network-interface/*", "arn:aws:ec2:*:*:volume/*"],
         "Condition": {"StringEquals": managed}},
        {"Effect": "Allow", "Action": ["ec2:CreateFleet", "ec2:RunInstances"],
         "Resource": ["arn:aws:ec2:*:*:subnet/*", "arn:aws:ec2:*:*:security-group/*",
                      "arn:aws:ec2:*::image/*", "arn:aws:resource-groups:*:*:group/*"]},
        {"Effect": "Allow", "Action": ["ec2:CreateFleet", "ec2:RunInstances"],
         "Resource": "arn:aws:ec2:*:*:launch-template/*",
         "Condition": {"StringEquals": {"ec2:ResourceTag/AmazonECSManaged": "true"}}},
        {"Effect": "Allow", "Action": ["ec2:CreateTags"],
         "Resource": ["arn:aws:ec2:*:*:fleet/*", "arn:aws:ec2:*:*:launch-template/*",
                      "arn:aws:ec2:*:*:network-interface/*", "arn:aws:ec2:*:*:instance/*",
                      "arn:aws:ec2:*:*:volume/*"],
         "Condition": {"StringEquals": {"ec2:CreateAction": [
             "CreateFleet", "CreateLaunchTemplate", "RunInstances", "CreateVolume"]}}},
        {"Effect": "Allow", "Action": ["iam:PassRole"], "Resource": instance_role_arn,
         "Condition": {"StringLike": {"iam:PassedToService": "ec2.*"}}},
        {"Effect": "Allow", "Action": [
            "ec2:DescribeInstances", "ec2:DescribeInstanceTypes", "ec2:DescribeLaunchTemplates",
            "ec2:DescribeNetworkInterfaces", "ec2:DescribeInstanceTypeOfferings",
            "ec2:DescribeAvailabilityZones", "ec2:DescribeSecurityGroups", "ec2:DescribeSubnets",
            "ec2:DescribeVpcs", "ec2:DescribeCapacityReservations",
            "resource-groups:ListGroupResources", "tag:GetResources"], "Resource": "*"},
    ]}


_AGENT_POLICY = {"Version": "2012-10-17", "Statement": [
    {"Effect": "Allow", "Action": ["ecs:DiscoverPollEndpoint"], "Resource": "*"},
    {"Effect": "Allow", "Action": ["ecs:RegisterContainerInstance", "ecs:SubmitAttachmentStateChanges",
                                   "ecs:SubmitTaskStateChange"],
     "Resource": "arn:aws:ecs:*:*:cluster/*"},
    {"Effect": "Allow", "Action": ["ecs:Poll", "ecs:StartTelemetrySession", "ecs:PutSystemLogEvents"],
     "Resource": "arn:aws:ecs:*:*:container-instance/*"},
]}


def _execution_policy(repo_arn: str) -> dict:
    return {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": ["ecr:GetAuthorizationToken"], "Resource": "*"},
        {"Effect": "Allow", "Action": ["ecr:BatchGetImage", "ecr:GetDownloadUrlForLayer",
                                       "ecr:BatchCheckLayerAvailability"], "Resource": repo_arn},
    ]}


def _managed_instances_queue(ctx, bat, ec2, iam, ecr) -> tuple[str, str, str, str, str]:
    """Network, roles, repository, an ECS_MANAGED_INSTANCES environment and its only queue."""
    subnet_id, sg_id = _network(ctx, ec2)
    repo = ecr.create_repository(
        repositoryName=ctx.unique_name("sim2real-behav-mi-repo-"),
        tags=[{"Key": _TAG_KEY, "Value": _TAG_VALUE}])["repository"]
    ctx.on_cleanup(lambda n=repo["repositoryName"]: _ignore_missing(
        lambda: ecr.delete_repository(repositoryName=n, force=True),
        "RepositoryNotFoundException"))
    inst_name, inst_arn = _role(ctx, iam, "sim2real-behav-mi-inst-", "ec2.amazonaws.com",
                                _AGENT_POLICY)
    profile_arn = _instance_profile(ctx, iam, inst_name)
    _, infra_arn = _role(ctx, iam, "sim2real-behav-mi-infra-", "ecs.amazonaws.com",
                         _infrastructure_policy(inst_arn))
    _, exec_arn = _role(ctx, iam, "sim2real-behav-mi-exec-", "ecs-tasks.amazonaws.com",
                        _execution_policy(repo["repositoryArn"]))
    # fixed-wait: IAM propagation of the new roles and instance profile exposes no condition to poll
    time.sleep(15)

    ce_name = ctx.unique_name("sim2real-behav-mi-ce-")
    resources = {
        "type": "ECS_MANAGED_INSTANCES",
        "maxvCpus": 2,
        "managedInstancesProvider": {
            "infrastructureRoleArn": infra_arn,
            "propagateTags": "CAPACITY_PROVIDER",
            "instanceLaunchTemplate": {
                "ec2InstanceProfileArn": profile_arn,
                "networkConfiguration": {"subnets": [subnet_id], "securityGroups": [sg_id]},
                "instanceRequirements": {"allowedInstanceTypes": [_INSTANCE_TYPE]},
            },
            "infrastructureOptimization": {"scaleInAfter": 0},
        },
        "capacityTags": {_TAG_KEY: _TAG_VALUE},
    }
    ce_arn = bat.create_compute_environment(
        computeEnvironmentName=ce_name, type="MANAGED", state="ENABLED",
        computeResources=resources, tags={_TAG_KEY: _TAG_VALUE})["computeEnvironmentArn"]
    ctx.on_cleanup(lambda: _remove_ce(ctx, bat, ec2, ce_name, subnet_id))
    ce = _poll(lambda: _ce(bat, ce_name), lambda v: v and v["status"] in ("VALID", "INVALID"),
               f"compute environment {ce_name} settled", _budget(ctx, _PROVISION_BUDGET_S))
    assert ce["status"] == "VALID", (
        f"compute environment status {ce['status']!r}: {ce.get('statusReason')!r}")

    jq_name = ctx.unique_name("sim2real-behav-mi-jq-")
    bat.create_job_queue(jobQueueName=jq_name, state="ENABLED", priority=1,
                         computeEnvironmentOrder=[{"order": 1, "computeEnvironment": ce_arn}],
                         tags={_TAG_KEY: _TAG_VALUE})
    ctx.on_cleanup(lambda: _remove_queue(ctx, bat, jq_name))
    jq = _poll(lambda: _queue(bat, jq_name), lambda v: v and v["status"] in ("VALID", "INVALID"),
               f"job queue {jq_name} settled", _budget(ctx, 120))
    assert jq["status"] == "VALID", f"job queue status {jq['status']!r}: {jq.get('statusReason')!r}"
    return jq_name, f"{repo['repositoryUri']}:v1", exec_arn, ce_name, subnet_id


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:data-plane", "concern:representation",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """SubmitJob on an ECS Managed Instances queue honours ecsPropertiesOverride: the job describes
    with the override command while its definition keeps its own, TerminateJob ends it with the
    given statusReason, and deleting the environment leaves no instance in its subnet.
    """
    bat, ec2 = ctx.client("batch"), ctx.client("ec2")
    iam, ecr = ctx.client("iam"), ctx.client("ecr")
    queue, image, exec_arn, ce_name, subnet_id = _managed_instances_queue(ctx, bat, ec2, iam, ecr)

    default_cmd = ["echo", "from-definition"]
    jd = bat.register_job_definition(
        jobDefinitionName=ctx.unique_name("sim2real-behav-mi-jd-"), type="container",
        platformCapabilities=["MANAGED_INSTANCES"],
        ecsProperties={"taskProperties": [{
            "executionRoleArn": exec_arn,
            "containers": [{"name": "main", "image": image, "essential": True,
                            "command": default_cmd,
                            "resourceRequirements": [{"type": "VCPU", "value": "1"},
                                                     {"type": "MEMORY", "value": "1024"}]}]}]},
        tags={_TAG_KEY: _TAG_VALUE})
    jd_arn = jd["jobDefinitionArn"]
    ctx.on_cleanup(lambda: _ignore_missing(
        lambda: bat.deregister_job_definition(jobDefinition=jd_arn), "ClientException"))

    job_name = ctx.unique_name("sim2real-behav-mi-job-")
    override_cmd = ["echo", f"override-{job_name[-8:]}"]
    sent = bat.submit_job(
        jobName=job_name, jobQueue=queue, jobDefinition=jd_arn,
        ecsPropertiesOverride={"taskProperties": [{"containers": [
            {"name": "main", "command": override_cmd}]}]})
    job_id = sent["jobId"]
    ctx.on_cleanup(lambda: bat.terminate_job(jobId=job_id, reason="cleanup"))
    assert _JOB_ID.match(job_id), f"jobId {job_id!r} is not a UUID"
    assert sent["ResponseMetadata"]["HTTPStatusCode"] == 200, (
        f"SubmitJob answered HTTP {sent['ResponseMetadata']['HTTPStatusCode']!r}")
    assert sent["jobName"] == job_name, f"SubmitJob echoed jobName {sent['jobName']!r}"

    job = _poll(lambda: bat.describe_jobs(jobs=[job_id])["jobs"], lambda v: v,
                "the submitted job described", _budget(ctx, 120))[0]
    container = job["ecsProperties"]["taskProperties"][0]["containers"][0]
    assert container["command"] == override_cmd, (
        f"the described job runs {container['command']!r}, expected the override {override_cmd!r}")
    assert container["image"] == image, f"the described job image is {container['image']!r}"
    assert job["jobDefinition"] == jd_arn, f"the job names definition {job['jobDefinition']!r}"

    defs = bat.describe_job_definitions(jobDefinitions=[jd_arn])["jobDefinitions"]
    kept = defs[0]["ecsProperties"]["taskProperties"][0]["containers"][0]["command"]
    assert kept == default_cmd, f"the override changed the definition's command to {kept!r}"

    reason = "terminated by request"
    bat.terminate_job(jobId=job_id, reason=reason)
    done = _poll(lambda: bat.describe_jobs(jobs=[job_id])["jobs"][0],
                 lambda v: v["status"] in ("FAILED", "SUCCEEDED"),
                 "the terminated job finished", _budget(ctx, 300))
    assert done.get("statusReason") == reason, f"statusReason is {done.get('statusReason')!r}"

    _remove_queue(ctx, bat, queue)
    _remove_ce(ctx, bat, ec2, ce_name, subnet_id)
    gone = _ce(bat, ce_name)
    assert gone is None or gone["status"] == "DELETED", f"the environment still reads {gone!r}"
    left = _live_instances(ec2, subnet_id)
    assert left == [], f"instances {left!r} remain in the subnet after the environment is deleted"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
