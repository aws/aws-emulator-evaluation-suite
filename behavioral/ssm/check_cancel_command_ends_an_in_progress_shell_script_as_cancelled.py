"""cancel-command-ends-an-in-progress-shell-script-as-cancelled."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cancel-command-ends-an-in-progress-shell-script-as-cancelled"
GROUP = "run-command"
SERVICES = ["ssm"]

_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")

_AMI_PARAMETER = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_CORE_POLICY = "arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore"
_INSTANCE_TYPE = "t3.micro"
_INVOCATION_TERMINAL = {
    "Success", "Cancelled", "Failed", "TimedOut", "Undeliverable", "Terminated",
    "InvalidPlatform", "AccessDenied", "DeliveryTimedOut", "ExecutionTimedOut",
}
# A distinctive duration, so the guest can tell this script's sleep from any other process.
_HOLD_SECONDS = 873


def _teardown(undo, *not_found):
    """Run ``undo()``; only the resource's own not-found codes mean it is already gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_for(read, done, *, budget_s, what):
    """Read until ``done(value)``; read first, then sleep at most 2 s between reads."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _delete_when_released(delete, *, gone, attempts=10):
    """Delete a network piece, backing off while an ENI of the terminated instance still holds it."""
    for attempt in range(attempts):
        try:
            delete()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code in gone:
                return
            if code != "DependencyViolation" or attempt == attempts - 1:
                raise
        time.sleep(min(2 ** attempt, 20))


def _network(ctx, ec2):
    """The check's own VPC: one public subnet in an AZ offering the instance type, egress only."""
    tag = [{"Key": "sim2real", "Value": CHECK}]
    vpc_id = ec2.create_vpc(
        CidrBlock="10.87.0.0/16",
        TagSpecifications=[{"ResourceType": "vpc", "Tags": tag}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _delete_when_released(lambda: ec2.delete_vpc(VpcId=vpc_id),
                                                 gone=("InvalidVpcID.NotFound",)))
    igw_id = ec2.create_internet_gateway(
        TagSpecifications=[{"ResourceType": "internet-gateway", "Tags": tag}],
    )["InternetGateway"]["InternetGatewayId"]
    ctx.on_cleanup(lambda: _delete_when_released(
        lambda: ec2.delete_internet_gateway(InternetGatewayId=igw_id),
        gone=("InvalidInternetGatewayID.NotFound",)))
    ec2.attach_internet_gateway(InternetGatewayId=igw_id, VpcId=vpc_id)
    ctx.on_cleanup(lambda: _delete_when_released(
        lambda: ec2.detach_internet_gateway(InternetGatewayId=igw_id, VpcId=vpc_id),
        gone=("Gateway.NotAttached", "InvalidInternetGatewayID.NotFound")))
    route_table = ec2.describe_route_tables(
        Filters=[{"Name": "vpc-id", "Values": [vpc_id]}, {"Name": "association.main",
                                                          "Values": ["true"]}]
    )["RouteTables"][0]["RouteTableId"]
    ec2.create_route(RouteTableId=route_table, DestinationCidrBlock="0.0.0.0/0",
                     GatewayId=igw_id)

    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_INSTANCE_TYPE]}],
    )["InstanceTypeOfferings"]}
    usable = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert usable, f"no available AZ offers {_INSTANCE_TYPE}; offerings {sorted(offered)!r}"
    subnet_id = ec2.create_subnet(
        VpcId=vpc_id, CidrBlock="10.87.1.0/24", AvailabilityZone=usable[0],
        TagSpecifications=[{"ResourceType": "subnet", "Tags": tag}],
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: _delete_when_released(lambda: ec2.delete_subnet(SubnetId=subnet_id),
                                                 gone=("InvalidSubnetID.NotFound",)))
    ec2.modify_subnet_attribute(SubnetId=subnet_id, MapPublicIpOnLaunch={"Value": True})

    group_id = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-cancel-cmd-sg-"),
        Description="sim2real outbound only, no ingress", VpcId=vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": tag}],
    )["GroupId"]
    ctx.on_cleanup(lambda: _delete_when_released(
        lambda: ec2.delete_security_group(GroupId=group_id),
        gone=("InvalidGroup.NotFound",)))
    return subnet_id, group_id


def _instance_profile(ctx, iam):
    """A role EC2 may assume carrying the managed-instance core policy, in its own profile."""
    name = ctx.unique_name("sim2real-cancel-cmd-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                    Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.attach_role_policy(RoleName=name, PolicyArn=_CORE_POLICY)
    ctx.on_cleanup(_teardown(
        lambda: iam.detach_role_policy(RoleName=name, PolicyArn=_CORE_POLICY), "NoSuchEntity"))
    iam.create_instance_profile(InstanceProfileName=name,
                                Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: iam.delete_instance_profile(InstanceProfileName=name),
                             "NoSuchEntity"))
    iam.add_role_to_instance_profile(InstanceProfileName=name, RoleName=name)
    ctx.on_cleanup(_teardown(
        lambda: iam.remove_role_from_instance_profile(InstanceProfileName=name, RoleName=name),
        "NoSuchEntity"))
    return name


def _launch(ec2, ami, profile, subnet_id, group_id, attempts=10):
    """RunInstances, retried while a just-created instance profile is not yet visible to EC2."""
    for attempt in range(attempts):
        try:
            return ec2.run_instances(
                ImageId=ami, InstanceType=_INSTANCE_TYPE, MinCount=1, MaxCount=1,
                SubnetId=subnet_id, SecurityGroupIds=[group_id],
                IamInstanceProfile={"Name": profile},
                MetadataOptions={"HttpTokens": "required"},
                TagSpecifications=[
                    {"ResourceType": "instance", "Tags": [{"Key": "sim2real", "Value": CHECK}]},
                    {"ResourceType": "volume", "Tags": [{"Key": "sim2real", "Value": CHECK}]},
                ],
            )["Instances"][0]["InstanceId"]
        except ClientError as exc:
            message = exc.response["Error"].get("Message", "")
            propagating = (exc.response["Error"]["Code"] == "InvalidParameterValue"
                           and "iamInstanceProfile" in message)
            if not propagating or attempt == attempts - 1:
                raise
        time.sleep(min(2 ** attempt, 15))
    raise AssertionError("unreachable")


def _terminate(ec2, instance_id):
    """Terminate and wait for 'terminated', so the ENI releases the subnet and security group."""
    ec2.terminate_instances(InstanceIds=[instance_id])
    ec2.get_waiter("instance_terminated").wait(
        InstanceIds=[instance_id], WaiterConfig={"Delay": 2, "MaxAttempts": 150})


def _invocation(ssm, command_id, instance_id):
    try:
        return ssm.get_command_invocation(CommandId=command_id, InstanceId=instance_id)
    except ClientError as exc:
        # The invocation record appears shortly after SendCommand returns.
        if exc.response["Error"]["Code"] == "InvocationDoesNotExist":
            return {"Status": "<not yet recorded>"}
        raise


def _run_shell(ssm, instance_id, lines):
    return ssm.send_command(
        InstanceIds=[instance_id], DocumentName="AWS-RunShellScript",
        Parameters={"commands": lines, "executionTimeout": ["1200"]},
        Comment="sim2real cancel command check",
    )["Command"]["CommandId"]


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:data-plane", "dp:api", "plane:data",
      "depends:aws-managed-policy:AmazonSSMManagedInstanceCore")
def run(ctx) -> None:
    """CancelCommand on a shell script still running on its managed node ends the invocation and
    the command as Cancelled, kills the script on the host, and never runs its remaining lines.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/monitor-commands.html
    Reference: https://docs.aws.amazon.com/systems-manager/latest/APIReference/API_CancelCommand.html
    """
    ec2, iam, ssm = ctx.client("ec2"), ctx.client("iam"), ctx.client("ssm")
    marker = ctx.unique_name("sim2real-cancel-")
    started_file, finished_file = f"/tmp/{marker}.started", f"/tmp/{marker}.finished"

    profile = _instance_profile(ctx, iam)
    subnet_id, group_id = _network(ctx, ec2)
    ami = ssm.get_parameter(Name=_AMI_PARAMETER)["Parameter"]["Value"]
    assert ami.startswith("ami-"), f"{_AMI_PARAMETER} resolved to {ami!r}"
    instance_id = _launch(ec2, ami, profile, subnet_id, group_id)
    ctx.on_cleanup(_teardown(lambda: _terminate(ec2, instance_id), "InvalidInstanceID.NotFound"))
    assert re.fullmatch(r"i-[0-9a-f]{8,17}", instance_id), (
        f"instance id has {len(instance_id)} chars"
    )

    def managed():
        nodes = ssm.describe_instance_information(
            Filters=[{"Key": "InstanceIds", "Values": [instance_id]}]
        )["InstanceInformationList"]
        return nodes[0]["PingStatus"] if nodes else "<not registered>"

    _wait_for(managed, lambda s: s == "Online", budget_s=600, what="managed node Online")

    long_id = _run_shell(ssm, instance_id, [
        f"touch {started_file}", f"sleep {_HOLD_SECONDS}", f"touch {finished_file}",
    ])
    assert _UUID.match(long_id), f"command id has {len(long_id)} chars"
    _wait_for(lambda: _invocation(ssm, long_id, instance_id)["Status"],
              lambda s: s == "InProgress" or s in _INVOCATION_TERMINAL,
              budget_s=180, what="long script picked up by the agent")
    # The started file shows the script is running on the host before it is cancelled.
    probe_id = _run_shell(ssm, instance_id, [
        f"for i in $(seq 1 60); do test -f {started_file} && break; sleep 1; done",
        f"test -f {started_file} && echo started-seen",
    ])
    assert _UUID.match(probe_id), f"command id has {len(probe_id)} chars"
    probe = _wait_for(lambda: _invocation(ssm, probe_id, instance_id),
                      lambda inv: inv["Status"] in _INVOCATION_TERMINAL,
                      budget_s=180, what="start probe terminal")
    assert probe["Status"] == "Success" and probe["StandardOutputContent"].strip() == "started-seen", (
        f"the long script never started on the host: {probe['Status']!r} "
        f"{probe.get('StandardOutputContent')!r}"
    )

    ssm.cancel_command(CommandId=long_id, InstanceIds=[instance_id])
    cancelled = _wait_for(lambda: _invocation(ssm, long_id, instance_id),
                          lambda inv: inv["Status"] in _INVOCATION_TERMINAL,
                          budget_s=180, what="cancelled invocation terminal")
    assert cancelled["Status"] == "Cancelled", (
        f"a cancelled running script's invocation ended {cancelled['Status']!r} / "
        f"{cancelled.get('StatusDetails')!r}"
    )
    assert cancelled["StatusDetails"] == "Cancelled", cancelled.get("StatusDetails")

    commands = ssm.list_commands(CommandId=long_id)["Commands"]
    assert [c["Status"] for c in commands] == ["Cancelled"], (
        f"ListCommands reports {[c.get('Status') for c in commands]!r} for the cancelled command"
    )

    # Independent read on the host: the sleep is gone and the line after it never ran.
    after_id = _run_shell(ssm, instance_id, [
        f"if pgrep -f 'sleep {_HOLD_SECONDS}' >/dev/null; then echo sleep-alive; "
        "else echo sleep-gone; fi",
        f"if test -f {finished_file}; then echo finished-present; else echo finished-absent; fi",
    ])
    assert _UUID.match(after_id), f"command id has {len(after_id)} chars"
    after = _wait_for(lambda: _invocation(ssm, after_id, instance_id),
                      lambda inv: inv["Status"] in _INVOCATION_TERMINAL,
                      budget_s=180, what="post-cancel probe terminal")
    assert after["Status"] == "Success", f"post-cancel probe ended {after['Status']!r}"
    lines = after["StandardOutputContent"].split()
    assert lines == ["sleep-gone", "finished-absent"], (
        f"after CancelCommand the host reports {lines!r}; the script must be killed mid-sleep"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
