"""run-command-execution-timeout-ends-the-invocation-timed-out-and-stops-the-script."""
from __future__ import annotations

import json
import time
from datetime import datetime, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "run-command-execution-timeout-ends-the-invocation-timed-out-and-stops-the-script"
GROUP = "run-command"
SERVICES = ["ssm"]

_AMI_PARAMETER = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_CORE_POLICY_ARN = "arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore"
_NODE_TYPE = "t3.micro"
_EXECUTION_TIMEOUT = 30
_SCRIPT_SLEEP = 120
_ONLINE_WAIT_S = 600
_COMMAND_WAIT_S = 300
_FINAL_STATES = {"Success", "Failed", "TimedOut", "Cancelled"}
_TAG = [{"Key": "purpose", "Value": "run-command-timeout"}]


def _teardown(undo, *not_found):
    """A cleanup running ``undo()`` where a failed delete raises unless it names a not-found code."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _bounded(ctx, wanted_s):
    """A wait length that never outlasts the time the runner still gives this check."""
    left = ctx.time_left()
    return wanted_s if left is None else max(0.0, min(wanted_s, left - 30))


def _until(ctx, read, done, wanted_s, what):
    """Call ``read()`` until ``done(value)``; raise naming ``what`` and the last value otherwise."""
    deadline = time.monotonic() + _bounded(ctx, wanted_s)
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen in time; last read was {value!r}")
        time.sleep(2)


def _retry_busy(fn, busy, attempts=10):
    """Run ``fn`` again with backoff while it answers one of the ``busy`` codes."""
    pause = 2.0
    for attempt in range(attempts):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in busy or attempt == attempts - 1:
                raise
            time.sleep(pause)
            pause = min(pause * 2, 20.0)
    return None


def _zone(ec2):
    """An available Availability Zone that offers the node type."""
    offered = {
        o["Location"]
        for o in ec2.describe_instance_type_offerings(
            LocationType="availability-zone",
            Filters=[{"Name": "instance-type", "Values": [_NODE_TYPE]}],
        )["InstanceTypeOfferings"]
    }
    zones = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}]
        )["AvailabilityZones"]
        if z["ZoneName"] in offered
    )
    assert zones, f"no available zone offers {_NODE_TYPE}; offered in {sorted(offered)!r}"
    return zones[0]


def _instance_role(ctx, iam, name):
    """A role EC2 assumes, carrying the managed-node policy, inside an instance profile."""
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "ec2.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }
        ],
    }
    iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust), Tags=_TAG)
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.attach_role_policy(RoleName=name, PolicyArn=_CORE_POLICY_ARN)
    ctx.on_cleanup(
        _teardown(
            lambda: iam.detach_role_policy(RoleName=name, PolicyArn=_CORE_POLICY_ARN),
            "NoSuchEntity",
        )
    )
    iam.create_instance_profile(InstanceProfileName=name, Tags=_TAG)
    ctx.on_cleanup(
        _teardown(lambda: iam.delete_instance_profile(InstanceProfileName=name), "NoSuchEntity")
    )
    iam.add_role_to_instance_profile(InstanceProfileName=name, RoleName=name)
    ctx.on_cleanup(
        _teardown(
            lambda: iam.remove_role_from_instance_profile(InstanceProfileName=name, RoleName=name),
            "NoSuchEntity",
        )
    )


def _public_subnet(ctx, ec2, name):
    """A VPC with one internet-routed subnet and a security group that admits nothing inbound."""

    def spec(kind):
        return [{"ResourceType": kind, "Tags": [*_TAG, {"Key": "Name", "Value": name}]}]

    vpc = ec2.create_vpc(CidrBlock="10.83.0.0/16", TagSpecifications=spec("vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    gateway = ec2.create_internet_gateway(TagSpecifications=spec("internet-gateway"))[
        "InternetGateway"
    ]["InternetGatewayId"]
    ctx.on_cleanup(
        _teardown(
            lambda: ec2.delete_internet_gateway(InternetGatewayId=gateway),
            "InvalidInternetGatewayID.NotFound",
        )
    )
    ec2.attach_internet_gateway(InternetGatewayId=gateway, VpcId=vpc)
    ctx.on_cleanup(
        _teardown(
            lambda: ec2.detach_internet_gateway(InternetGatewayId=gateway, VpcId=vpc),
            "Gateway.NotAttached",
            "InvalidInternetGatewayID.NotFound",
        )
    )
    subnet = ec2.create_subnet(
        VpcId=vpc,
        CidrBlock="10.83.1.0/24",
        AvailabilityZone=_zone(ec2),
        TagSpecifications=spec("subnet"),
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(
        _teardown(
            lambda: _retry_busy(lambda: ec2.delete_subnet(SubnetId=subnet), ("DependencyViolation",)),
            "InvalidSubnetID.NotFound",
        )
    )
    ec2.modify_subnet_attribute(SubnetId=subnet, MapPublicIpOnLaunch={"Value": True})
    table = ec2.create_route_table(VpcId=vpc, TagSpecifications=spec("route-table"))[
        "RouteTable"
    ]["RouteTableId"]
    ctx.on_cleanup(
        _teardown(lambda: ec2.delete_route_table(RouteTableId=table), "InvalidRouteTableID.NotFound")
    )
    ec2.create_route(RouteTableId=table, DestinationCidrBlock="0.0.0.0/0", GatewayId=gateway)
    association = ec2.associate_route_table(RouteTableId=table, SubnetId=subnet)["AssociationId"]
    ctx.on_cleanup(
        _teardown(
            lambda: ec2.disassociate_route_table(AssociationId=association),
            "InvalidAssociationID.NotFound",
        )
    )
    group = ec2.create_security_group(
        GroupName=name,
        Description="managed node, no inbound rules",
        VpcId=vpc,
        TagSpecifications=spec("security-group"),
    )["GroupId"]
    ctx.on_cleanup(
        _teardown(
            lambda: _retry_busy(lambda: ec2.delete_security_group(GroupId=group), ("DependencyViolation",)),
            "InvalidGroup.NotFound",
        )
    )
    return subnet, group


def _terminate(ctx, ec2, instance_id):
    """Terminate the node and wait until EC2 reports it terminated, so its interface is released."""
    ec2.terminate_instances(InstanceIds=[instance_id])

    def state():
        found = ec2.describe_instances(InstanceIds=[instance_id])["Reservations"]
        return found[0]["Instances"][0]["State"]["Name"] if found else "terminated"

    _until(ctx, state, lambda s: s == "terminated", 600, f"termination of {instance_id}")


def _managed_node(ctx, ec2, ssm, iam, name, user_data=None):
    """Launch one node with the role and network above and wait until its agent reports Online."""
    _instance_role(ctx, iam, name)
    subnet, group = _public_subnet(ctx, ec2, name)
    image = ssm.get_parameter(Name=_AMI_PARAMETER)["Parameter"]["Value"]
    assert image.startswith("ami-"), f"{_AMI_PARAMETER} resolved to {image!r}, not an AMI id"
    launch = {
        "ImageId": image,
        "InstanceType": _NODE_TYPE,
        "MinCount": 1,
        "MaxCount": 1,
        "SubnetId": subnet,
        "SecurityGroupIds": [group],
        "IamInstanceProfile": {"Name": name},
        "MetadataOptions": {"HttpTokens": "required", "HttpEndpoint": "enabled"},
        "TagSpecifications": [
            {"ResourceType": "instance", "Tags": [*_TAG, {"Key": "Name", "Value": name}]},
            {"ResourceType": "volume", "Tags": [*_TAG, {"Key": "Name", "Value": name}]},
        ],
    }
    if user_data is not None:
        launch["UserData"] = user_data
    # A new instance profile can take a few seconds before EC2 accepts it.
    reservation = _retry_busy(lambda: ec2.run_instances(**launch), ("InvalidParameterValue",))
    instance_id = reservation["Instances"][0]["InstanceId"]
    ctx.on_cleanup(
        _teardown(lambda: _terminate(ctx, ec2, instance_id), "InvalidInstanceID.NotFound")
    )

    def ping():
        found = ssm.describe_instance_information(
            Filters=[{"Key": "InstanceIds", "Values": [instance_id]}]
        )["InstanceInformationList"]
        return found[0]["PingStatus"] if found else None

    _until(ctx, ping, lambda p: p == "Online", _ONLINE_WAIT_S, f"{instance_id} reporting Online")
    return instance_id


def _send(ssm, instance_id, commands, comment):
    """Send an AWS-RunShellScript command with the short execution timeout; return its id."""
    sent = ssm.send_command(
        InstanceIds=[instance_id],
        DocumentName="AWS-RunShellScript",
        Comment=comment,
        Parameters={"commands": commands, "executionTimeout": [str(_EXECUTION_TIMEOUT)]},
    )
    return sent["Command"]["CommandId"]


def _final(ctx, ssm, command_id, instance_id, what):
    """The invocation record once it reaches a final status."""

    def read():
        try:
            return ssm.get_command_invocation(CommandId=command_id, InstanceId=instance_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "InvocationDoesNotExist":
                return {"Status": "NotYetListed"}
            raise

    return _until(ctx, read, lambda r: r["Status"] in _FINAL_STATES, _COMMAND_WAIT_S, what)


def _stamp(value):
    """A Run Command execution timestamp as an aware datetime."""
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


# timing:real-time — ttl: 30 s https://docs.aws.amazon.com/systems-manager/latest/userguide/monitor-commands.html
@tags(
    "axis:negative-delivery",
    "cap:c3",
    "cap:c4",
    "concern:data-plane",
    "dp:api",
    "plane:data",
    "timing:real-time",
    "depends:aws-managed-policy:AmazonSSMManagedInstanceCore",
)
def run(ctx) -> None:
    """A script outliving its executionTimeout ends TimedOut (ExecutionTimedOut, ResponseCode 137),
    and the agent stops it: its later step never runs, while a twin script within the timeout does.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/monitor-commands.html
    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/documents-command-ssm-plugin-reference.html
    """
    ec2, ssm, iam = ctx.client("ec2"), ctx.client("ssm"), ctx.client("iam")
    name = ctx.unique_name()
    instance_id = _managed_node(ctx, ec2, ssm, iam, name)
    on_time = f"/var/tmp/{name}-on-time"
    late = f"/var/tmp/{name}-late"

    control_sent = datetime.now(timezone.utc)
    control_id = _send(
        ssm, instance_id, ["sleep 2", f"echo reached > {on_time}", "echo control-done"], "control"
    )
    control = _final(ctx, ssm, control_id, instance_id, "the control command finishing")
    pickup_s = max(0.0, (_stamp(control["ExecutionStartDateTime"]) - control_sent).total_seconds())
    outcome = (control["Status"], control["StatusDetails"], control["ResponseCode"])
    assert outcome == ("Success", "Success", 0), (
        f"the control script within its timeout ended {outcome!r}"
    )
    assert control["StandardOutputContent"] == "control-done\n", (
        f"the control printed {control['StandardOutputContent']!r}"
    )

    slow_id = _send(
        ssm, instance_id, [f"sleep {_SCRIPT_SLEEP}", f"echo reached > {late}"], "outlives timeout"
    )
    slow = _final(ctx, ssm, slow_id, instance_id, "the slow command reaching a final status")
    assert slow["Status"] == "TimedOut", (
        f"a {_SCRIPT_SLEEP} s script under a {_EXECUTION_TIMEOUT} s executionTimeout ended "
        f"{slow['Status']!r} ({slow['StatusDetails']!r})"
    )
    assert slow["StatusDetails"] == "ExecutionTimedOut", (
        f"the timed-out invocation's StatusDetails was {slow['StatusDetails']!r}"
    )
    # The agent kills the script, so the shell reports 128 + SIGKILL.
    assert slow["ResponseCode"] == 137, (
        f"the timed-out invocation's ResponseCode was {slow['ResponseCode']!r}, expected 137"
    )
    ran_for = (_stamp(slow["ExecutionEndDateTime"]) - _stamp(slow["ExecutionStartDateTime"]))
    # elapsed-bound: the executionTimeout is the documented minimum run before the agent stops it
    assert ran_for.total_seconds() >= _EXECUTION_TIMEOUT - 5, (
        f"the invocation ended TimedOut after {ran_for.total_seconds():.1f} s, before its "
        f"{_EXECUTION_TIMEOUT} s executionTimeout"
    )

    listed = _until(
        ctx,
        lambda: ssm.list_command_invocations(CommandId=slow_id, Details=True)["CommandInvocations"],
        lambda found: bool(found) and found[0]["Status"] in _FINAL_STATES,
        _COMMAND_WAIT_S,
        "ListCommandInvocations showing the slow command's final status",
    )
    assert [i["InstanceId"] for i in listed] == [instance_id], (
        f"ListCommandInvocations for the slow command named {len(listed)} invocation(s)"
    )
    plugins = [(p["Name"], p["Status"]) for p in listed[0]["CommandPlugins"]]
    assert plugins == [("aws:runShellScript", "TimedOut")], (
        f"the slow command's plugins were {plugins!r}"
    )

    # Hold until the stopped script, counted from its own start, would have written its file
    # had it kept running, with a margin of three times the control's measured pickup latency.
    write_due = _stamp(slow["ExecutionStartDateTime"]).timestamp() + _SCRIPT_SLEEP
    margin = max(15.0, 3 * pickup_s)
    remaining = max(0.0, write_due + margin - datetime.now(timezone.utc).timestamp())
    assert _bounded(ctx, remaining + 120) >= remaining + 120, (
        f"only {ctx.time_left()!r} s are left, too few to outwait the {_SCRIPT_SLEEP} s script"
    )
    # fixed-wait: an absence holds only once the stopped script's write was due on the node.
    time.sleep(remaining)
    probe_id = _send(
        ssm,
        instance_id,
        [f"cat {on_time}", f"if test -e {late}; then echo late-present; else echo late-absent; fi"],
        "probe",
    )
    probe = _final(ctx, ssm, probe_id, instance_id, "the probe command finishing")
    assert probe["Status"] == "Success", (
        f"the probe ended {probe['Status']!r}: {probe['StandardErrorContent']!r}"
    )
    assert probe["StandardOutputContent"] == "reached\nlate-absent\n", (
        f"after the timeout the node held {probe['StandardOutputContent']!r}: the control's file "
        "must exist and the stopped script's must not"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
