"""run-command-output-streams-into-the-named-log-group-split-by-stdout-and-stderr."""
from __future__ import annotations

import hashlib
import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "run-command-output-streams-into-the-named-log-group-split-by-stdout-and-stderr"
GROUP = "cross-service"
SERVICES = ["ec2", "iam", "logs", "ssm"]

_BUDGET_S = 1200.0
_AMI_PARAMETER = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_SSM_CORE = "arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore"
_TYPE = "t3.micro"
_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
})


def _code(exc: ClientError) -> str:
    return exc.response["Error"]["Code"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if _code(exc) in not_found:
                return
            raise

    return run_undo


def _settle(undo, *not_found: str, busy: tuple = (), attempts: int = 8) -> None:
    """Retry ``undo`` with backoff while a dependent is still releasing it."""
    delay = 2.0
    for attempt in range(attempts):
        try:
            undo()
            return
        except ClientError as exc:
            if _code(exc) in not_found:
                return
            if _code(exc) not in busy or attempt == attempts - 1:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 20.0)


def _deadline(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    budget = cap_s if left is None else min(cap_s, max(left - 120.0, 30.0))
    return time.monotonic() + budget


def _poll(read, done, *, until: float, what: str, interval_s: float = 2.0):
    """Read until ``done(value)``; raises naming the last value when the deadline passes."""
    last = None
    while True:
        last = read()
        if done(last):
            return last
        if time.monotonic() > until:
            raise AssertionError(f"timed out waiting for {what}; last read {last!r}")
        time.sleep(interval_s)


def _network(ctx, ec2, tag):
    """A VPC whose one public subnet reaches the regional endpoints through an internet gateway."""
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_TYPE]}])["InstanceTypeOfferings"]}
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert zones, f"no available zone offers {_TYPE}; offerings {sorted(offered)!r}"

    vpc = ec2.create_vpc(CidrBlock="10.91.0.0/16",
                         TagSpecifications=[{"ResourceType": "vpc", "Tags": tag}])["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _settle(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound",
                                   busy=("DependencyViolation",)))
    igw = ec2.create_internet_gateway(
        TagSpecifications=[{"ResourceType": "internet-gateway", "Tags": tag}],
    )["InternetGateway"]["InternetGatewayId"]

    def drop_gateway() -> None:
        _settle(lambda: ec2.detach_internet_gateway(InternetGatewayId=igw, VpcId=vpc),
                "Gateway.NotAttached", "InvalidInternetGatewayID.NotFound",
                busy=("DependencyViolation",))
        _settle(lambda: ec2.delete_internet_gateway(InternetGatewayId=igw),
                "InvalidInternetGatewayID.NotFound", busy=("DependencyViolation",))

    ctx.on_cleanup(drop_gateway)
    ec2.attach_internet_gateway(InternetGatewayId=igw, VpcId=vpc)
    table = ec2.describe_route_tables(Filters=[
        {"Name": "vpc-id", "Values": [vpc]}, {"Name": "association.main", "Values": ["true"]},
    ])["RouteTables"][0]["RouteTableId"]
    ec2.create_route(RouteTableId=table, DestinationCidrBlock="0.0.0.0/0", GatewayId=igw)
    ctx.on_cleanup(_teardown(
        lambda: ec2.delete_route(RouteTableId=table, DestinationCidrBlock="0.0.0.0/0"),
        "InvalidRoute.NotFound", "InvalidRouteTableID.NotFound"))
    subnet = ec2.create_subnet(
        VpcId=vpc, CidrBlock="10.91.4.0/24", AvailabilityZone=zones[0],
        TagSpecifications=[{"ResourceType": "subnet", "Tags": tag}])["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: _settle(lambda: ec2.delete_subnet(SubnetId=subnet),
                                   "InvalidSubnetID.NotFound", busy=("DependencyViolation",)))
    ec2.modify_subnet_attribute(SubnetId=subnet, MapPublicIpOnLaunch={"Value": True})
    group = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-xsvc-rc-"), VpcId=vpc,
        Description="sim2real run command node, no inbound rules",
        TagSpecifications=[{"ResourceType": "security-group", "Tags": tag}])["GroupId"]
    ctx.on_cleanup(lambda: _settle(lambda: ec2.delete_security_group(GroupId=group),
                                   "InvalidGroup.NotFound", busy=("DependencyViolation",)))
    return subnet, group


def _node_profile(ctx, iam, log_group_arn: str, tag_value: str) -> str:
    """An instance profile allowed to register with Systems Manager and write one log group."""
    name = ctx.unique_name("sim2real-xsvc-rc-")
    iam.create_role(RoleName=name, AssumeRolePolicyDocument=_TRUST,
                    Tags=[{"Key": "sim2real", "Value": tag_value}])

    def drop_role() -> None:
        _teardown(lambda: iam.detach_role_policy(RoleName=name, PolicyArn=_SSM_CORE),
                  "NoSuchEntity")()
        _teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="command-output"),
                  "NoSuchEntity")()
        _settle(lambda: iam.delete_role(RoleName=name), "NoSuchEntity", busy=("DeleteConflict",))

    ctx.on_cleanup(drop_role)
    iam.attach_role_policy(RoleName=name, PolicyArn=_SSM_CORE)
    iam.put_role_policy(RoleName=name, PolicyName="command-output", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "logs:DescribeLogGroups", "Resource": "*"},
            {"Effect": "Allow",
             "Action": ["logs:CreateLogGroup", "logs:CreateLogStream",
                        "logs:DescribeLogStreams", "logs:PutLogEvents"],
             "Resource": [log_group_arn, f"{log_group_arn}:*"]},
        ],
    }))
    iam.create_instance_profile(InstanceProfileName=name,
                                Tags=[{"Key": "sim2real", "Value": tag_value}])

    def drop_profile() -> None:
        _teardown(lambda: iam.remove_role_from_instance_profile(
            InstanceProfileName=name, RoleName=name), "NoSuchEntity")()
        _settle(lambda: iam.delete_instance_profile(InstanceProfileName=name), "NoSuchEntity",
                busy=("DeleteConflict",))

    ctx.on_cleanup(drop_profile)
    iam.add_role_to_instance_profile(InstanceProfileName=name, RoleName=name)
    return name


def _launch(ec2, ami: str, profile: str, subnet: str, group: str, tag) -> str:
    """RunInstances, retried while the new instance profile is not yet visible to EC2."""
    delay = 2.0
    for attempt in range(10):
        try:
            resv = ec2.run_instances(
                ImageId=ami, InstanceType=_TYPE, MinCount=1, MaxCount=1,
                SubnetId=subnet, SecurityGroupIds=[group],
                IamInstanceProfile={"Name": profile},
                MetadataOptions={"HttpTokens": "required"},
                TagSpecifications=[{"ResourceType": rt, "Tags": tag} for rt in ("instance", "volume")])
            return resv["Instances"][0]["InstanceId"]
        except ClientError as exc:
            if _code(exc) != "InvalidParameterValue" or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 20.0)
    raise AssertionError("unreachable")


def _terminate(ec2, instance: str, until: float) -> None:
    """Terminate and wait for terminated: the subnet and group deletes depend on it."""
    try:
        ec2.terminate_instances(InstanceIds=[instance])
    except ClientError as exc:
        if _code(exc) == "InvalidInstanceID.NotFound":
            return
        raise
    _poll(lambda: ec2.describe_instances(InstanceIds=[instance])["Reservations"][0]
          ["Instances"][0]["State"]["Name"],
          lambda s: s == "terminated", until=until, what=f"instance {instance} to terminate",
          interval_s=2.0)


def _stream_names(logs, group: str, prefix: str) -> set:
    names = set()
    for page in logs.get_paginator("describe_log_streams").paginate(
            logGroupName=group, logStreamNamePrefix=prefix):
        names.update(s["logStreamName"] for s in page["logStreams"])
    return names


def _stream_text(logs, group: str, stream: str) -> str:
    """Every event message of one stream, oldest first, joined."""
    messages, token = [], None
    for _ in range(20):
        kw = {"logGroupName": group, "logStreamName": stream, "startFromHead": True}
        if token:
            kw["nextToken"] = token
        page = logs.get_log_events(**kw)
        messages.extend(e["message"] for e in page["events"])
        if page.get("nextForwardToken") in (None, token):
            break
        token = page["nextForwardToken"]
    return "".join(messages)


def _send(ssm, instance: str, group: str, commands: list, until: float) -> str:
    """SendCommand with CloudWatch output, retried while the node is not yet a valid target."""
    while True:
        try:
            command = ssm.send_command(
                InstanceIds=[instance], DocumentName="AWS-RunShellScript",
                Parameters={"commands": commands}, TimeoutSeconds=300,
                CloudWatchOutputConfig={"CloudWatchOutputEnabled": True,
                                        "CloudWatchLogGroupName": group},
            )["Command"]["CommandId"]
            assert _UUID.fullmatch(command), f"CommandId {command!r} is not a UUID"
            return command
        except ClientError as exc:
            if _code(exc) != "InvalidInstanceId" or time.monotonic() > until:
                raise
        time.sleep(2.0)


def _finished(ssm, command: str, instance: str, until: float) -> dict:
    def read():
        try:
            return ssm.get_command_invocation(CommandId=command, InstanceId=instance)
        except ClientError as exc:
            if _code(exc) == "InvocationDoesNotExist":
                return {}
            raise

    return _poll(read, lambda r: r.get("Status") in ("Success", "Failed", "Cancelled", "TimedOut"),
                 until=until, what=f"command {command} to finish")


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data",
      "depends:aws-managed-policy:AmazonSSMManagedInstanceCore")
def run(ctx) -> None:
    """Run Command output lands in the named log group as CommandID/InstanceID/PluginID/stdout and
    /stderr streams carrying what the node printed; a run with no error output gets no stderr stream.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/sysman-rc-setting-up-cwlogs.html
    """
    until = _deadline(ctx, _BUDGET_S)
    ec2 = ctx.client("ec2")
    iam = ctx.client("iam")
    logs = ctx.client("logs")
    ssm = ctx.client("ssm")
    tag = [{"Key": "sim2real", "Value": CHECK}]
    token = uuid.uuid4().hex

    group = ctx.unique_name("sim2real-xsvc-rc-output-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: logs.delete_log_group(logGroupName=group),
                             "ResourceNotFoundException"))
    group_arn = f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:{group}"

    profile = _node_profile(ctx, iam, group_arn, CHECK)
    subnet, sg = _network(ctx, ec2, tag)
    ami = ssm.get_parameter(Name=_AMI_PARAMETER)["Parameter"]["Value"]
    instance = _launch(ec2, ami, profile, subnet, sg, tag)
    ctx.on_cleanup(lambda: _terminate(ec2, instance, time.monotonic() + 240.0))

    def online():
        listed = ssm.describe_instance_information(
            Filters=[{"Key": "InstanceIds", "Values": [instance]}])["InstanceInformationList"]
        return listed[0]["PingStatus"] if listed else None

    _poll(online, lambda s: s == "Online", until=until,
          what=f"the agent on {instance} to report Online")

    # A stdout-only run goes first; its stream set is read again only after a later run
    # has delivered both of its streams, so a late stderr stream would have landed by then.
    quiet = _send(ssm, instance, group, [f"echo 'quiet-{token[:12]}'"], until)
    quiet_done = _finished(ssm, quiet, instance, until)
    assert quiet_done["Status"] == "Success", f"the quiet command ended {quiet_done['Status']!r}"
    plugins = ssm.list_command_invocations(CommandId=quiet, Details=True)["CommandInvocations"]
    # A stream name cannot hold ':', so the plugin's "aws:runShellScript" is written with a '-'.
    plugin = plugins[0]["CommandPlugins"][0]["Name"].replace(":", "-")
    quiet_prefix = f"{quiet}/{instance}/{plugin}/"
    quiet_text = _poll(lambda: _stream_text(logs, group, f"{quiet_prefix}stdout")
                       if f"{quiet_prefix}stdout" in _stream_names(logs, group, f"{quiet}/")
                       else "",
                       lambda t: f"quiet-{token[:12]}" in t, until=until,
                       what="the quiet run's stdout line")
    assert quiet_text.strip() == f"quiet-{token[:12]}", f"quiet stdout stream holds {quiet_text!r}"

    # One run writes to both channels; the digest is computed on the node, so only real
    # execution can produce it.
    both = _send(ssm, instance, group, [
        f"printf '%s' '{token}' | sha256sum | cut -d' ' -f1",
        f"echo 'stderr-{token[:12]}' 1>&2",
    ], until)
    done = _finished(ssm, both, instance, until)
    assert done["Status"] == "Success", f"the two-channel command ended {done['Status']!r}: {done!r}"
    digest = hashlib.sha256(token.encode()).hexdigest()
    assert done["StandardOutputContent"].strip() == digest, (
        f"inline stdout {done['StandardOutputContent']!r}, expected the sha256 {digest!r}")

    prefix = f"{both}/{instance}/{plugin}/"
    expected = {f"{prefix}stdout", f"{prefix}stderr"}
    streams = _poll(lambda: _stream_names(logs, group, f"{both}/"), lambda s: s >= expected,
                    until=until, what=f"streams {sorted(expected)!r} in {group}")
    assert streams == expected, f"streams for the two-channel run: {sorted(streams)!r}"
    out_text = _poll(lambda: _stream_text(logs, group, f"{prefix}stdout"),
                     lambda t: digest in t, until=until, what="the digest in the stdout stream")
    assert out_text.strip() == digest, f"stdout stream holds {out_text!r}, expected {digest!r}"
    err_text = _poll(lambda: _stream_text(logs, group, f"{prefix}stderr"),
                     lambda t: f"stderr-{token[:12]}" in t, until=until,
                     what="the marker in the stderr stream")
    assert err_text.strip() == f"stderr-{token[:12]}", f"stderr stream holds {err_text!r}"
    assert digest not in err_text, f"stdout leaked into the stderr stream: {err_text!r}"

    quiet_streams = _stream_names(logs, group, f"{quiet}/")
    assert quiet_streams == {f"{quiet_prefix}stdout"}, (
        f"a run with no error output produced streams {sorted(quiet_streams)!r}")
    settled = _stream_text(logs, group, f"{quiet_prefix}stdout")
    assert settled.strip() == f"quiet-{token[:12]}", f"quiet stdout stream now holds {settled!r}"

    _terminate(ec2, instance, until)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
