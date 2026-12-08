"""update-compute-environment-job-execution-timeout-range-rejected."""
from __future__ import annotations

import json
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-compute-environment-job-execution-timeout-range-rejected"
GROUP = "validation"
SERVICES = ["batch"]

_INSTANCE_TYPE = "m5.large"
_TAG = {"sim2real": "update-policy-timeout-range"}

# The permissions the ECS container agent uses on a Batch-managed instance.
_AGENT_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Action": [
                "ecs:CreateCluster",
                "ecs:DeregisterContainerInstance",
                "ecs:DiscoverPollEndpoint",
                "ecs:Poll",
                "ecs:RegisterContainerInstance",
                "ecs:StartTelemetrySession",
                "ecs:UpdateContainerInstancesState",
                "ecs:Submit*",
                "ecr:GetAuthorizationToken",
                "ecr:BatchCheckLayerAvailability",
                "ecr:GetDownloadUrlForLayer",
                "ecr:BatchGetImage",
                "logs:CreateLogStream",
                "logs:PutLogEvents",
            ],
            "Resource": "*",
        }
    ],
}


def _gone_on(*codes):
    """Wrap a delete so that only the resource's own not-found codes count as already deleted."""

    def wrap(undo):
        def run_undo():
            try:
                undo()
            except ClientError as exc:
                if exc.response["Error"]["Code"] in codes:
                    return
                raise

        return run_undo

    return wrap


def _refusal(fn):
    """(code, message) of the refusal ``fn`` raises; a success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _ce(batch, name):
    found = batch.describe_compute_environments(computeEnvironments=[name])["computeEnvironments"]
    return found[0] if found else None


def _settle(ctx, batch, name, budget_s=420):
    """Poll until the compute environment leaves CREATING/UPDATING; return its description."""
    deadline = time.monotonic() + min(budget_s, ctx.time_left() - 30)
    while True:
        ce = _ce(batch, name)
        assert ce is not None, f"compute environment {name!r} is not described"
        if ce["status"] not in ("CREATING", "UPDATING"):
            return ce
        assert time.monotonic() < deadline, f"compute environment still {ce['status']!r}"
        time.sleep(2)


def _remove_ce(ctx, batch, name, state):
    """Disable, delete and wait until the compute environment no longer describes."""
    ce = _ce(batch, name)
    if ce is None:
        state["ce_gone"] = True
        return
    deadline = time.monotonic() + 480
    while ce is not None and ce["status"] in ("CREATING", "UPDATING"):
        assert time.monotonic() < deadline, f"compute environment {name!r} stuck {ce['status']!r}"
        time.sleep(2)
        ce = _ce(batch, name)
    if ce is not None and ce["state"] != "DISABLED":
        batch.update_compute_environment(computeEnvironment=name, state="DISABLED")
        ce = _ce(batch, name)
        while ce is not None and ce["status"] == "UPDATING":
            assert time.monotonic() < deadline, f"compute environment {name!r} stuck UPDATING"
            time.sleep(2)
            ce = _ce(batch, name)
    if ce is not None and ce["status"] != "DELETING":
        batch.delete_compute_environment(computeEnvironment=name)
    while _ce(batch, name) is not None:
        assert time.monotonic() < deadline, f"compute environment {name!r} still present after delete"
        time.sleep(2)
    state["ce_gone"] = True


def _network(ctx, ec2, state):
    """A VPC with one public subnet in an AZ offering the instance type, and a security group."""
    tag = lambda kind: [{"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": _TAG["sim2real"]},
                                                        {"Key": "Name", "Value": ctx.unique_name("sim2real-behav-")}]}]

    def guarded(undo, what):
        def run_undo():
            if not state.get("ce_gone"):
                raise AssertionError(f"{what} kept: the compute environment using it was not confirmed deleted")
            undo()

        return run_undo

    offered = {
        o["Location"]
        for o in ec2.describe_instance_type_offerings(
            LocationType="availability-zone",
            Filters=[{"Name": "instance-type", "Values": [_INSTANCE_TYPE]}],
        )["InstanceTypeOfferings"]
    }
    zones = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}]
        )["AvailabilityZones"]
        if z["ZoneName"] in offered
    )
    assert zones, f"no available zone offers {_INSTANCE_TYPE}; offerings: {sorted(offered)!r}"

    vpc_id = ec2.create_vpc(CidrBlock="10.71.0.0/16", TagSpecifications=tag("vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(guarded(_gone_on("InvalidVpcID.NotFound")(lambda: ec2.delete_vpc(VpcId=vpc_id)), vpc_id))
    assert vpc_id.startswith("vpc-"), f"VpcId has an unexpected shape: {vpc_id!r}"

    igw_id = ec2.create_internet_gateway(TagSpecifications=tag("internet-gateway"))["InternetGateway"][
        "InternetGatewayId"
    ]
    ctx.on_cleanup(
        guarded(
            _gone_on("InvalidInternetGatewayID.NotFound")(
                lambda: ec2.delete_internet_gateway(InternetGatewayId=igw_id)
            ),
            igw_id,
        )
    )
    ec2.attach_internet_gateway(InternetGatewayId=igw_id, VpcId=vpc_id)
    ctx.on_cleanup(
        guarded(
            _gone_on("Gateway.NotAttached", "InvalidInternetGatewayID.NotFound")(
                lambda: ec2.detach_internet_gateway(InternetGatewayId=igw_id, VpcId=vpc_id)
            ),
            igw_id,
        )
    )
    main_rt = ec2.describe_route_tables(
        Filters=[{"Name": "vpc-id", "Values": [vpc_id]}, {"Name": "association.main", "Values": ["true"]}]
    )["RouteTables"][0]["RouteTableId"]
    ec2.create_route(RouteTableId=main_rt, DestinationCidrBlock="0.0.0.0/0", GatewayId=igw_id)

    subnet_id = ec2.create_subnet(
        VpcId=vpc_id, CidrBlock="10.71.1.0/24", AvailabilityZone=zones[0], TagSpecifications=tag("subnet")
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(
        guarded(_gone_on("InvalidSubnetID.NotFound")(lambda: ec2.delete_subnet(SubnetId=subnet_id)), subnet_id)
    )
    assert subnet_id.startswith("subnet-"), f"SubnetId has an unexpected shape: {subnet_id!r}"
    ec2.modify_subnet_attribute(SubnetId=subnet_id, MapPublicIpOnLaunch={"Value": True})

    sg_id = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-behav-sg-"),
        Description="sim2real batch compute environment",
        VpcId=vpc_id,
        TagSpecifications=tag("security-group"),
    )["GroupId"]
    ctx.on_cleanup(
        guarded(_gone_on("InvalidGroup.NotFound")(lambda: ec2.delete_security_group(GroupId=sg_id)), sg_id)
    )
    assert sg_id.startswith("sg-"), f"GroupId has an unexpected shape: {sg_id!r}"
    return subnet_id, sg_id


def _instance_profile(ctx, iam, state):
    """An instance profile whose role carries the container agent's permissions inline."""
    name = ctx.unique_name("sim2real-behav-batch-node-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"}, "Action": "sts:AssumeRole"}
        ],
    }

    def guarded(undo):
        def run_undo():
            if not state.get("ce_gone"):
                raise AssertionError(f"{name} kept: the compute environment using it was not confirmed deleted")
            undo()

        return run_undo

    iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": _TAG["sim2real"]}],
    )
    ctx.on_cleanup(guarded(_gone_on("NoSuchEntity")(lambda: iam.delete_role(RoleName=name))))
    iam.put_role_policy(RoleName=name, PolicyName="container-agent", PolicyDocument=json.dumps(_AGENT_POLICY))
    ctx.on_cleanup(
        guarded(
            _gone_on("NoSuchEntity")(lambda: iam.delete_role_policy(RoleName=name, PolicyName="container-agent"))
        )
    )
    arn = iam.create_instance_profile(
        InstanceProfileName=name, Tags=[{"Key": "sim2real", "Value": _TAG["sim2real"]}]
    )["InstanceProfile"]["Arn"]
    ctx.on_cleanup(
        guarded(_gone_on("NoSuchEntity")(lambda: iam.delete_instance_profile(InstanceProfileName=name)))
    )
    assert arn == f"arn:aws:iam::{ctx.account}:instance-profile/{name}", f"instance profile ARN: {arn!r}"
    iam.add_role_to_instance_profile(InstanceProfileName=name, RoleName=name)
    ctx.on_cleanup(
        guarded(
            _gone_on("NoSuchEntity")(
                lambda: iam.remove_role_from_instance_profile(InstanceProfileName=name, RoleName=name)
            )
        )
    )
    return arn


def _create_ce(ctx, batch, name, profile_arn, subnet_id, sg_id):
    """Create the EC2 compute environment, retrying only while IAM propagates the profile."""
    for attempt in range(8):
        try:
            return batch.create_compute_environment(
                computeEnvironmentName=name,
                type="MANAGED",
                state="ENABLED",
                computeResources={
                    "type": "EC2",
                    # updatePolicy is updatable only under BEST_FIT_PROGRESSIVE or SPOT_CAPACITY_OPTIMIZED.
                    "allocationStrategy": "BEST_FIT_PROGRESSIVE",
                    "minvCpus": 0,
                    "desiredvCpus": 0,
                    "maxvCpus": 2,
                    "instanceTypes": [_INSTANCE_TYPE],
                    "subnets": [subnet_id],
                    "securityGroupIds": [sg_id],
                    "instanceRole": profile_arn,
                },
                tags=_TAG,
            )
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "ClientException" or "instance" not in err.get("Message", "").lower() or attempt == 7:
                raise
        time.sleep(min(2 ** attempt, 15))
    raise AssertionError("unreachable")


def _timeout_of(batch, name):
    return _ce(batch, name).get("updatePolicy", {}).get("jobExecutionTimeoutMinutes")


def _await_timeout(ctx, batch, name, want, budget_s=420):
    """Poll until the stored timeout reads ``want`` and the environment is settled; raise on the deadline."""
    deadline = time.monotonic() + min(budget_s, ctx.time_left() - 30)
    while True:
        ce = _ce(batch, name)
        assert ce is not None, f"compute environment {name!r} is not described"
        seen = ce.get("updatePolicy", {}).get("jobExecutionTimeoutMinutes")
        if seen == want and ce["status"] not in ("CREATING", "UPDATING"):
            return seen
        assert time.monotonic() < deadline, (
            f"timeout still reads {seen!r} (status {ce['status']!r}) while waiting for {want!r}"
        )
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An EC2 compute environment's update-policy job timeout stores 1 and 7200 minutes, refuses
    7201 and -1 leaving the stored value, and takes 0 as unset, falling back to the 30-min default.
    """
    batch = ctx.client("batch")
    unchecked = ctx.client("batch", config=Config(parameter_validation=False))
    ec2 = ctx.client("ec2")
    iam = ctx.client("iam")
    state: dict = {}

    profile_arn = _instance_profile(ctx, iam, state)
    subnet_id, sg_id = _network(ctx, ec2, state)

    name = ctx.unique_name("sim2real-behav-ce-")
    # Registered before the create so a failed create still confirms the name absent before the network goes.
    ctx.on_cleanup(lambda: _remove_ce(ctx, batch, name, state))
    created = _create_ce(ctx, batch, name, profile_arn, subnet_id, sg_id)
    ce_arn = created["computeEnvironmentArn"]
    assert ce_arn == f"arn:aws:batch:{ctx.region}:{ctx.account}:compute-environment/{name}", (
        f"computeEnvironmentArn: {ce_arn!r}"
    )
    ready = _settle(ctx, batch, name)
    assert ready["status"] == "VALID", f"compute environment became {ready['status']!r}: {ready.get('statusReason')!r}"

    batch.update_compute_environment(computeEnvironment=name, updatePolicy={"jobExecutionTimeoutMinutes": 7200})
    stored = _await_timeout(ctx, batch, name, 7200)
    assert stored == 7200, f"after setting 7200 the timeout reads {stored!r}"

    code, message = _refusal(
        lambda: batch.update_compute_environment(
            computeEnvironment=name, updatePolicy={"jobExecutionTimeoutMinutes": 7201}
        )
    )
    assert code == "ClientException", f"7201 minutes was refused with {code!r}"
    assert message == "Job execution timeout must be between 1 and 7200.", (
        f"7201 minutes refused with {message!r}"
    )
    assert _timeout_of(batch, name) == 7200, f"a refused 7201 changed the timeout to {_timeout_of(batch, name)!r}"

    batch.update_compute_environment(computeEnvironment=name, updatePolicy={"jobExecutionTimeoutMinutes": 1})
    stored = _await_timeout(ctx, batch, name, 1)
    assert stored == 1, f"after setting 1 the timeout reads {stored!r}"

    # A zero timeout is taken as unset: the policy falls back to its 30-minute default.
    unchecked.update_compute_environment(computeEnvironment=name, updatePolicy={"jobExecutionTimeoutMinutes": 0})
    stored = _await_timeout(ctx, batch, name, 30)
    assert stored == 30, f"after sending 0 the timeout reads {stored!r}"

    code, message = _refusal(
        lambda: unchecked.update_compute_environment(
            computeEnvironment=name, updatePolicy={"jobExecutionTimeoutMinutes": -1}
        )
    )
    assert code == "ClientException", f"-1 minutes was refused with {code!r}"
    assert message == "Job execution timeout must be between 1 and 7200.", (
        f"-1 minutes refused with {message!r}"
    )
    assert _timeout_of(batch, name) == 30, f"a refused -1 changed the timeout to {_timeout_of(batch, name)!r}"

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
