"""send-command-echoes-each-parameter-as-a-string-list-and-the-node-runs-each-line."""
from __future__ import annotations

import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "send-command-echoes-each-parameter-as-a-string-list-and-the-node-runs-each-line"
GROUP = "run-command"
SERVICES = ["ec2", "ssm"]

_IMAGE_PARAM = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_CORE_POLICY = "arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore"
_TYPE = "t3.micro"
_DONE = ("Success", "Failed", "Cancelled", "TimedOut")
_COMMAND_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_INSTANCE_ID = re.compile(r"i-[0-9a-f]{8,17}")


def _teardown(undo, *not_found):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _left(ctx, cap):
    left = ctx.time_left()
    left = 900.0 if left is None else left
    return max(5.0, min(cap, left - 120.0))


def _wait_for(read, done, budget_s, what):
    """Read until ``done`` holds on the answer; raise naming the last answer when time is up."""
    deadline = time.monotonic() + budget_s
    pause = 1.0
    while True:
        got = read()
        if done(got):
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen within {budget_s:.0f}s; last read {got!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 2.0)


def _zone_subnet(ec2, net):
    offered = {
        o["Location"]
        for o in ec2.describe_instance_type_offerings(
            LocationType="availability-zone",
            Filters=[{"Name": "instance-type", "Values": [_TYPE]}],
        )["InstanceTypeOfferings"]
    }
    up = {
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}]
        )["AvailabilityZones"]
    }
    zones = sorted(z for z in net.subnets if z in offered and z in up)
    assert zones, f"no zone of the network offers {_TYPE}: offered {sorted(offered)!r}"
    return net.subnets[zones[0]]


def _drop_instance(ec2, instance_id):
    ec2.terminate_instances(InstanceIds=[instance_id])
    deadline = time.monotonic() + 240
    while True:
        res = ec2.describe_instances(InstanceIds=[instance_id])["Reservations"]
        state = res[0]["Instances"][0]["State"]["Name"] if res else "terminated"
        if state == "terminated":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"instance still {state!r} after its terminate")
        time.sleep(2)


def _drop_profile(iam, profile, role):
    try:
        iam.remove_role_from_instance_profile(InstanceProfileName=profile, RoleName=role)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise
    _teardown(lambda: iam.delete_instance_profile(InstanceProfileName=profile), "NoSuchEntity")()


def _drop_role(iam, role):
    try:
        iam.detach_role_policy(RoleName=role, PolicyArn=_CORE_POLICY)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise
    _teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity")()


def _managed_node(ctx):
    """Launch a tagged instance with a Systems Manager profile and wait until its agent is Online."""
    ec2, iam, ssm = ctx.client("ec2"), ctx.client("iam"), ctx.client("ssm")
    name = ctx.unique_name("sim2real-xsvc-rc-")
    tag = [{"Key": "sim2real", "Value": CHECK}, {"Key": "Name", "Value": name}]

    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust), Tags=tag)
    ctx.on_cleanup(lambda r=name: _drop_role(iam, r))
    iam.attach_role_policy(RoleName=name, PolicyArn=_CORE_POLICY)
    profile = iam.create_instance_profile(InstanceProfileName=name, Tags=tag)["InstanceProfile"]
    ctx.on_cleanup(lambda p=name: _drop_profile(iam, p, p))
    iam.add_role_to_instance_profile(InstanceProfileName=name, RoleName=name)

    net = ctx.network()
    sg = ec2.create_security_group(
        GroupName=name, Description="sim2real run command node, no inbound rule",
        VpcId=net.vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": tag}],
    )["GroupId"]
    ctx.on_cleanup(_teardown(lambda g=sg: ec2.delete_security_group(GroupId=g),
                             "InvalidGroup.NotFound"))
    subnet = _zone_subnet(ec2, net)
    image = ssm.get_parameter(Name=_IMAGE_PARAM)["Parameter"]["Value"]

    launched = None
    for attempt in range(8):
        try:
            launched = ec2.run_instances(
                ImageId=image, InstanceType=_TYPE, MinCount=1, MaxCount=1,
                SubnetId=subnet, SecurityGroupIds=[sg],
                IamInstanceProfile={"Arn": profile["Arn"]},
                MetadataOptions={"HttpTokens": "required"},
                TagSpecifications=[{"ResourceType": "instance", "Tags": tag},
                                   {"ResourceType": "volume", "Tags": tag}],
            )["Instances"][0]["InstanceId"]
            break
        except ClientError as exc:
            # A new instance profile is refused by EC2 until IAM has propagated it.
            if exc.response["Error"]["Code"] != "InvalidParameterValue" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(lambda i=launched: _drop_instance(ec2, i))
    assert _INSTANCE_ID.fullmatch(launched), f"RunInstances returned instance id {launched!r}"

    _wait_for(
        lambda: ssm.describe_instance_information(
            Filters=[{"Key": "InstanceIds", "Values": [launched]}]
        )["InstanceInformationList"],
        lambda rows: bool(rows) and rows[0].get("PingStatus") == "Online",
        _left(ctx, 600), "the instance registering with Systems Manager",
    )
    return launched


@tags(
    "axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation",
    "depends:aws-managed-policy:AmazonSSMManagedInstanceCore", "dp:api", "plane:data",
)
def run(ctx) -> None:
    """SendCommand returns exactly the parameters it was given, each value a list of strings,
    ListCommands reads the same back, and the node runs each list element as its own line.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/patch-manager-cli-commands.html
    """
    ssm = ctx.client("ssm")
    node = _managed_node(ctx)

    first, second = f"alpha-{uuid.uuid4().hex[:12]}", f"beta-{uuid.uuid4().hex[:12]}"
    sent = {"commands": [f"echo {first}", f"echo {second}"], "executionTimeout": ["120"]}
    command = ssm.send_command(
        InstanceIds=[node], DocumentName="AWS-RunShellScript", Parameters=sent,
        TimeoutSeconds=600, Comment="sim2real parameter echo",
    )["Command"]
    command_id = command["CommandId"]
    assert _COMMAND_ID.fullmatch(command_id), f"SendCommand returned CommandId {command_id!r}"
    assert command["Parameters"] == sent, (
        f"SendCommand returned Parameters {command['Parameters']!r}, expected exactly {sent!r}"
    )
    assert command["DocumentName"] == "AWS-RunShellScript", (
        f"SendCommand names document {command['DocumentName']!r}"
    )

    listed = _wait_for(lambda: ssm.list_commands(CommandId=command_id)["Commands"], bool,
                       _left(ctx, 60), "ListCommands listing the command")
    assert [c["CommandId"] for c in listed] == [command_id], (
        f"ListCommands by id returned {len(listed)} command(s), expected the one sent"
    )
    assert listed[0]["Parameters"] == sent, (
        f"ListCommands reads Parameters {listed[0]['Parameters']!r}, expected {sent!r}"
    )

    def _invocation():
        try:
            return ssm.get_command_invocation(CommandId=command_id, InstanceId=node)
        except ClientError as exc:
            # The invocation is not readable until the command has reached the node.
            if exc.response["Error"]["Code"] == "InvocationDoesNotExist":
                return {"Status": None}
            raise

    inv = _wait_for(_invocation, lambda r: r["Status"] in _DONE, _left(ctx, 300),
                    "the command reaching a final status")
    assert inv["Status"] == "Success", (
        f"the command ended {inv['Status']!r}: {inv.get('StandardErrorContent', '')[-200:]!r}"
    )
    assert inv["ResponseCode"] == 0, f"the script exited {inv['ResponseCode']!r}"
    assert inv["StandardOutputContent"] == f"{first}\n{second}\n", (
        f"the node printed {inv['StandardOutputContent']!r}, expected the two lines in order"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
