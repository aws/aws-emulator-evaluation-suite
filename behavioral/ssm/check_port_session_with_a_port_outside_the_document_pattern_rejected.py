"""port-session-with-a-port-outside-the-document-pattern-rejected."""

from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "port-session-with-a-port-outside-the-document-pattern-rejected"
GROUP = "session-port-forwarding"
SERVICES = ["ssm"]

_LABEL = [{"Key": "sim2real", "Value": CHECK}]
_CORE = "arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore"
_AL2023 = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_SIZE = "t3.nano"
_PORT_DOC = "AWS-StartPortForwardingSession"
# The document's portNumber pattern admits 1..65535.
_PORT_PATTERN = ("^([1-9]|[1-9][0-9]{1,3}|[1-5][0-9]{4}|6[0-4][0-9]{3}|65[0-4][0-9]{2}"
                 "|655[0-2][0-9]|6553[0-5])$")
_HIGHEST, _PAST_HIGHEST = "65535", "65536"
_ID_SHAPE = re.compile(r"^[A-Za-z0-9_.@+=,-]+-[a-z0-9]+$")


def _undo(fn, *gone):
    """A teardown that raises unless ``fn`` succeeds or reports one of ``gone``."""

    def call():
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return call


def _within(ctx, cap_s, floor_s=10.0):
    left = ctx.time_left()
    return cap_s if left is None else max(floor_s, min(cap_s, left - 60.0))


def _refusal(fn):
    """``(code, message)`` of the error ``fn`` raises; a success raises naming what came back."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {got!r}")


def _registered_node(ctx):
    """A managed t3.nano node, with its role and network, once it pings Systems Manager."""
    iam, ec2, ssm = ctx.client("iam"), ctx.client("ec2"), ctx.client("ssm")
    role = ctx.unique_name("sim2real-pneg-")
    iam.create_role(RoleName=role, Tags=_LABEL, AssumeRolePolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole",
                                                "Principal": {"Service": "ec2.amazonaws.com"}}]}))
    ctx.on_cleanup(_undo(lambda r=role: iam.delete_role(RoleName=r), "NoSuchEntity"))
    iam.attach_role_policy(RoleName=role, PolicyArn=_CORE)
    ctx.on_cleanup(_undo(lambda r=role: iam.detach_role_policy(RoleName=r, PolicyArn=_CORE),
                         "NoSuchEntity"))
    iam.create_instance_profile(InstanceProfileName=role, Tags=_LABEL)
    ctx.on_cleanup(_undo(lambda r=role: iam.delete_instance_profile(InstanceProfileName=r),
                         "NoSuchEntity"))
    iam.add_role_to_instance_profile(InstanceProfileName=role, RoleName=role)
    ctx.on_cleanup(_undo(lambda r=role: iam.remove_role_from_instance_profile(
        InstanceProfileName=r, RoleName=r), "NoSuchEntity"))

    net = ctx.network()
    sg = ec2.create_security_group(
        GroupName=role, Description="sim2real node without ingress", VpcId=net.vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": _LABEL}])["GroupId"]
    assert re.match(r"^sg-[0-9a-f]{8,17}$", sg), f"security group id shape; got {sg!r}"

    def drop_group(gid=sg):
        # The interface of a terminating node holds the group briefly.
        for n in range(10):
            try:
                ec2.delete_security_group(GroupId=gid)
                return
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "DependencyViolation" or n == 9:
                    raise
            time.sleep(min(2 ** n, 20))

    ctx.on_cleanup(_undo(drop_group, "InvalidGroup.NotFound"))

    ami = ssm.get_parameter(Name=_AL2023)["Parameter"]["Value"]
    assert ami.startswith("ami-"), f"the image parameter holds an image id; got {ami!r}"
    offers = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_SIZE]}])["InstanceTypeOfferings"]}
    usable = [z for z in net.availability_zones if z in offers]
    assert usable, f"no zone among {net.availability_zones!r} offers {_SIZE}"
    node = None
    for n in range(10):
        # RunInstances refuses a new instance profile until it has propagated.
        try:
            node = ec2.run_instances(
                ImageId=ami, InstanceType=_SIZE, MinCount=1, MaxCount=1,
                SubnetId=net.subnets[usable[0]], SecurityGroupIds=[sg],
                IamInstanceProfile={"Name": role}, MetadataOptions={"HttpTokens": "required"},
                TagSpecifications=[{"ResourceType": "instance", "Tags": _LABEL},
                                   {"ResourceType": "volume", "Tags": _LABEL}],
            )["Instances"][0]["InstanceId"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValue" or n == 9:
                raise
            time.sleep(min(2 ** n, 15))
    assert re.match(r"^i-[0-9a-f]{8,17}$", node), f"instance id shape; got {node!r}"

    def stop_node(iid=node):
        ec2.terminate_instances(InstanceIds=[iid])
        # Termination outlasts what the check has left; the security group needs it gone.
        until = time.monotonic() + _within(ctx, 300.0, floor_s=240.0)
        while True:
            states = [i["State"]["Name"] for r in ec2.describe_instances(
                InstanceIds=[iid])["Reservations"] for i in r["Instances"]]
            if states in ([], ["terminated"]):
                return
            if time.monotonic() > until:
                raise AssertionError(f"instance still {states!r} after its terminate")
            time.sleep(2)

    ctx.on_cleanup(_undo(stop_node, "InvalidInstanceID.NotFound"))

    until = time.monotonic() + _within(ctx, 600.0)
    while True:
        found = ssm.describe_instance_information(
            Filters=[{"Key": "InstanceIds", "Values": [node]}])["InstanceInformationList"]
        if found and found[0].get("PingStatus") == "Online":
            return node
        if time.monotonic() > until:
            raise AssertionError(f"the node never pinged Online: {found!r}")
        time.sleep(2)


def _active_for(ssm, node):
    ids, token = [], None
    while True:
        page = ssm.describe_sessions(
            State="Active", Filters=[{"key": "Target", "value": node}],
            **({"NextToken": token} if token else {}))
        ids += [s["SessionId"] for s in page["Sessions"]]
        token = page.get("NextToken")
        if not token:
            return sorted(ids)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control",
      "depends:aws-managed-policy:AmazonSSMManagedInstanceCore")
def run(ctx) -> None:
    """StartSession refuses a port session whose portNumber is past the document's pattern
    (65536) and opens none, while the highest port the pattern admits (65535) starts one.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/APIReference/API_StartSession.html
    """
    ssm = ctx.client("ssm")
    node = _registered_node(ctx)

    control = None
    for n in range(10):
        try:
            control = ssm.start_session(Target=node, DocumentName=_PORT_DOC,
                                        Parameters={"portNumber": [_HIGHEST]})
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "TargetNotConnected" or n == 9:
                raise
            time.sleep(min(2 ** n, 15))
    sid = control["SessionId"]

    def end(s=sid):
        # An ended session refuses TerminateSession, so only an active one is ended.
        if s in _active_for(ssm, node):
            ssm.terminate_session(SessionId=s)

    ctx.on_cleanup(_undo(end, "DoesNotExistException"))
    assert _ID_SHAPE.match(sid) and len(sid) <= 96, f"session id shape; got {sid!r}"

    until = time.monotonic() + _within(ctx, 60.0)
    while sid not in _active_for(ssm, node):
        assert time.monotonic() < until, "the control session is listed as active"
        time.sleep(2)

    got = _refusal(lambda: ssm.start_session(Target=node, DocumentName=_PORT_DOC,
                                             Parameters={"portNumber": [_PAST_HIGHEST]}))
    assert got == ("InvalidParameters", f'Parameter "portNumber" has value "{_PAST_HIGHEST}" '
                   f'not matching "{_PORT_PATTERN}".'), f"port 65536 is refused; got {got!r}"
    assert _active_for(ssm, node) == [sid], (
        f"the refused request opens no session; active sessions {_active_for(ssm, node)!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
