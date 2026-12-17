"""ecs-managed-instances-compute-environment-min-vcpus-rejected."""
from __future__ import annotations

import ipaddress
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ecs-managed-instances-compute-environment-min-vcpus-rejected"
GROUP = "compute-environment"
SERVICES = ["batch"]

_TAG = {"check": "ecs-mi-min-vcpus"}
_EC2_TAGS = [{"Key": "check", "Value": "ecs-mi-min-vcpus"}]
_REFUSAL = "Error executing request, Exception : minvCpus is not applicable for ECS_MANAGED_INSTANCES."
_REQUEST_ID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
_CE_ARN = r"arn:aws[a-z-]*:batch:{region}:{account}:compute-environment/{name}"


def _deadline(ctx, wanted_s: float, floor_s: float = 30.0) -> float:
    """A monotonic deadline of ``wanted_s`` seconds, cut to the time the runner still allows."""
    left = ctx.time_left()
    span = wanted_s if left is None else max(floor_s, min(wanted_s, left - 20.0))
    return time.monotonic() + span


def _gone_ok(undo, *codes: str, message_has: str | None = None):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found answer."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] in codes and (message_has is None or message_has in err.get("Message", "")):
                return
            raise

    return run_undo


def _ce(bat, name: str):
    found = bat.describe_compute_environments(computeEnvironments=[name])["computeEnvironments"]
    return found[0] if found else None


def _ce_settled(ctx, bat, name: str, wanted_s: float) -> dict:
    """Poll until the environment leaves CREATING/UPDATING; raise naming its last status."""
    end = _deadline(ctx, wanted_s)
    last = None
    while True:
        last = _ce(bat, name)
        if last is not None and last["status"] in ("VALID", "INVALID"):
            return last
        if time.monotonic() > end:
            raise AssertionError(f"compute environment {name} never settled; last read {last!r}")
        time.sleep(2)


def _delete_ce(ctx, bat, ecs, name: str) -> None:
    """Disable, delete and wait until both the environment and its ECS cluster are gone."""
    ce = _ce(bat, name)
    if ce is None or ce["status"] == "DELETED":
        return
    cluster = ce.get("ecsClusterArn")
    if ce["state"] != "DISABLED":
        bat.update_compute_environment(computeEnvironment=name, state="DISABLED")
    _ce_settled(ctx, bat, name, 300)
    bat.delete_compute_environment(computeEnvironment=name)
    end = _deadline(ctx, 420)
    while True:
        ce = _ce(bat, name)
        if ce is None or ce["status"] == "DELETED":
            break
        if time.monotonic() > end:
            raise AssertionError(f"compute environment {name} still {ce['status']!r} after its delete")
        time.sleep(2)
    if cluster:
        while True:
            live = [c for c in ecs.describe_clusters(clusters=[cluster])["clusters"]
                    if c["status"] != "INACTIVE"]
            if not live:
                return
            if time.monotonic() > end:
                raise AssertionError(f"backing ECS cluster still {live[0]['status']!r} after the delete")
            time.sleep(2)


def _own_subnet(ctx, ec2) -> tuple[str, str]:
    """A tagged /28 subnet and an ingress-free security group of this check in the run's VPC."""
    net = ctx.network()
    block = ipaddress.ip_network(net.cidr)
    tail = list(block.subnets(new_prefix=28))[-24:]
    subnet_id = None
    for cidr in tail[::3]:
        try:
            subnet_id = ec2.create_subnet(
                VpcId=net.vpc_id, CidrBlock=str(cidr), AvailabilityZone=net.availability_zones[0],
                TagSpecifications=[{"ResourceType": "subnet", "Tags": _EC2_TAGS}],
            )["Subnet"]["SubnetId"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidSubnet.Conflict":
                raise
    assert subnet_id is not None, f"every candidate /28 in {net.cidr} is taken"
    ctx.on_cleanup(_gone_ok(lambda s=subnet_id: _delete_net(ctx, ec2.delete_subnet, SubnetId=s),
                            "InvalidSubnetID.NotFound"))
    assert re.fullmatch(r"subnet-[0-9a-f]{8,17}", subnet_id), f"subnet id shape: {subnet_id!r}"
    sg_id = ec2.create_security_group(
        GroupName=ctx.unique_name() + "-mi-sg", Description="batch managed instances",
        VpcId=net.vpc_id, TagSpecifications=[{"ResourceType": "security-group", "Tags": _EC2_TAGS}],
    )["GroupId"]
    ctx.on_cleanup(_gone_ok(lambda g=sg_id: _delete_net(ctx, ec2.delete_security_group, GroupId=g),
                            "InvalidGroup.NotFound"))
    assert re.fullmatch(r"sg-[0-9a-f]{8,17}", sg_id), f"security group id shape: {sg_id!r}"
    return subnet_id, sg_id


def _delete_net(ctx, delete, **ident) -> None:
    """Delete a subnet or group, waiting out a DependencyViolation while ENIs drain."""
    end = _deadline(ctx, 180)
    pause = 2.0
    for _ in range(10):
        try:
            delete(**ident)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "DependencyViolation" or time.monotonic() > end:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 30.0)
    delete(**ident)


def _role(ctx, iam, suffix: str, service: str, policy: dict) -> tuple[str, str]:
    name = ctx.unique_name() + suffix
    trust = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": {"Service": service}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "check", "Value": "ecs-mi-min-vcpus"}])["Role"]["Arn"]
    ctx.on_cleanup(_gone_ok(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:aws[a-z-]*:iam::{ctx.account}:role/{name}", arn), f"role arn: {arn!r}"
    iam.put_role_policy(RoleName=name, PolicyName="inline", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_gone_ok(lambda n=name: iam.delete_role_policy(RoleName=n, PolicyName="inline"),
                            "NoSuchEntity"))
    return name, arn


def _instance_profile(ctx, iam) -> tuple[str, str]:
    """An EC2 role carrying the container agent's actions inline, wrapped in an instance profile."""
    agent = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Resource": "*", "Action": [
        "ecs:DiscoverPollEndpoint", "ecs:RegisterContainerInstance", "ecs:Poll",
        "ecs:StartTelemetrySession", "ecs:PutSystemLogEvents", "ecs:SubmitAttachmentStateChanges",
        "ecs:SubmitTaskStateChange"]}]}
    role_name, role_arn = _role(ctx, iam, "-mi-node", "ec2.amazonaws.com", agent)
    profile = ctx.unique_name() + "-mi-prof"
    arn = iam.create_instance_profile(InstanceProfileName=profile,
                                      Tags=[{"Key": "check", "Value": "ecs-mi-min-vcpus"}]
                                      )["InstanceProfile"]["Arn"]
    ctx.on_cleanup(_gone_ok(lambda p=profile: iam.delete_instance_profile(InstanceProfileName=p),
                            "NoSuchEntity"))
    assert re.fullmatch(rf"arn:aws[a-z-]*:iam::{ctx.account}:instance-profile/{profile}", arn), (
        f"instance profile arn: {arn!r}")
    iam.add_role_to_instance_profile(InstanceProfileName=profile, RoleName=role_name)
    ctx.on_cleanup(_gone_ok(lambda p=profile, r=role_name: iam.remove_role_from_instance_profile(
        InstanceProfileName=p, RoleName=r), "NoSuchEntity"))
    return arn, role_arn


def _infrastructure_role(ctx, iam, node_role_arn: str) -> str:
    """The role ECS assumes to launch the managed instances, with its EC2 actions inline."""
    policy = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Resource": "*", "Action": [
            "ec2:CreateLaunchTemplate", "ec2:CreateLaunchTemplateVersion", "ec2:ModifyLaunchTemplate",
            "ec2:CreateFleet", "ec2:RunInstances", "ec2:CreateTags", "ec2:DescribeInstances",
            "ec2:DescribeInstanceTypes", "ec2:DescribeLaunchTemplates", "ec2:DescribeNetworkInterfaces",
            "ec2:DescribeInstanceTypeOfferings", "ec2:DescribeAvailabilityZones",
            "ec2:DescribeSecurityGroups", "ec2:DescribeSubnets", "ec2:DescribeVpcs",
            "ec2:DescribeCapacityReservations"]},
        {"Effect": "Allow", "Action": "iam:PassRole", "Resource": node_role_arn,
         "Condition": {"StringLike": {"iam:PassedToService": "ec2.*"}}},
    ]}
    return _role(ctx, iam, "-mi-infra", "ecs.amazonaws.com", policy)[1]


def _refusal(ctx, bat, ecs, request: dict) -> tuple[str, str, int]:
    """(code, message, HTTP status) of a create expected to be refused; an acceptance raises."""
    try:
        bat.create_compute_environment(**request)
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", ""), exc.response["ResponseMetadata"]["HTTPStatusCode"]
    ctx.on_cleanup(lambda n=request["computeEnvironmentName"]: _delete_ce(ctx, bat, ecs, n))
    raise AssertionError("a compute environment setting minvCpus 0 on ECS_MANAGED_INSTANCES was accepted")


def _create_until_valid(ctx, bat, ecs, request: dict) -> tuple[dict, dict]:
    """Create the environment and wait until it settles VALID.

    ECS cannot assume an infrastructure role IAM has not yet propagated to it; that one reason
    is recreated under the same name a bounded number of times, anything else fails at once.
    """
    name = request["computeEnvironmentName"]
    registered = False
    # fixed-wait: IAM exposes no condition saying a new role is assumable by ecs.amazonaws.com
    time.sleep(10)
    for attempt in range(3):
        created = bat.create_compute_environment(**request)
        if not registered:
            ctx.on_cleanup(lambda n=name: _delete_ce(ctx, bat, ecs, n))
            registered = True
        ce = _ce_settled(ctx, bat, name, 600)
        reason = ce.get("statusReason") or ""
        if ce["status"] == "VALID" or "ServiceAccessDeniedException" not in reason or attempt == 2:
            return created, ce
        _delete_ce(ctx, bat, ecs, name)
    raise AssertionError(f"compute environment {name} never settled VALID")


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """minvCpus on an ECS_MANAGED_INSTANCES environment is refused with ClientException and creates
    nothing; the identical request without minvCpus is accepted under the same name and reaches VALID.

    Reference: https://docs.aws.amazon.com/batch/latest/userguide/ecs-managed-instances-compute-environments.html
    """
    bat = ctx.client("batch")
    ecs = ctx.client("ecs")
    iam = ctx.client("iam")
    ec2 = ctx.client("ec2")

    subnet_id, sg_id = _own_subnet(ctx, ec2)
    profile_arn, node_role_arn = _instance_profile(ctx, iam)
    infra_arn = _infrastructure_role(ctx, iam, node_role_arn)

    name = ctx.unique_name() + "-mi-ce"
    resources = {
        "type": "ECS_MANAGED_INSTANCES",
        "maxvCpus": 4,
        "managedInstancesProvider": {
            "infrastructureRoleArn": infra_arn,
            "instanceLaunchTemplate": {
                "ec2InstanceProfileArn": profile_arn,
                "networkConfiguration": {"subnets": [subnet_id], "securityGroups": [sg_id]},
            },
        },
    }
    request = {"computeEnvironmentName": name, "type": "MANAGED", "state": "ENABLED", "tags": _TAG}

    code, message, status = _refusal(
        ctx, bat, ecs, {**request, "computeResources": {**resources, "minvCpus": 0}})
    shaped = re.fullmatch(rf"(.*), RequestId: {_REQUEST_ID}", message)
    assert shaped is not None, f"refusal message does not end in a request id: {message!r}"
    assert (code, shaped.group(1)) == ("ClientException", _REFUSAL), (
        f"expected ClientException {_REFUSAL!r}, got {code!r} {shaped.group(1)!r}")
    assert status == 400, f"refusal HTTP status was {status!r}, expected 400"

    listed = bat.describe_compute_environments(computeEnvironments=[name])["computeEnvironments"]
    assert listed == [], f"the refused create left an environment behind: {listed!r}"

    created, ce = _create_until_valid(ctx, bat, ecs, {**request, "computeResources": resources})
    assert created["computeEnvironmentName"] == name, f"created name: {created['computeEnvironmentName']!r}"
    arn_shape = _CE_ARN.format(region=re.escape(ctx.region), account=ctx.account, name=re.escape(name))
    assert re.fullmatch(arn_shape, created["computeEnvironmentArn"]), (
        f"compute environment arn shape: {created['computeEnvironmentArn']!r}")
    assert ce["status"] == "VALID", f"environment settled {ce['status']!r}: {ce.get('statusReason')!r}"
    assert ce["computeEnvironmentArn"] == created["computeEnvironmentArn"], (
        f"described arn differs from the created one: {ce['computeEnvironmentArn']!r}")
    got = ce["computeResources"]
    assert got["type"] == "ECS_MANAGED_INSTANCES", f"computeResources.type: {got['type']!r}"
    assert got["maxvCpus"] == 4, f"maxvCpus: {got['maxvCpus']!r}"
    assert "minvCpus" not in got, f"minvCpus read back on an environment created without it: {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
