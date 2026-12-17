"""rsa-key-imported-in-rfc4716-form-reaches-the-instance-as-its-openssh-authorized-key."""
from __future__ import annotations

import hashlib
import json
import re
import textwrap
import time

from botocore.exceptions import ClientError
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from behavioral_harness import tags

CHECK = "rsa-key-imported-in-rfc4716-form-reaches-the-instance-as-its-openssh-authorized-key"
GROUP = "key-pair-delivery"
SERVICES = ["ec2", "ssm"]

_IMAGE = "resolve:ssm:/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_TYPE = "t3.micro"
_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}
# What the agent needs to register and take Run Command work, and nothing else.
_AGENT = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Resource": "*", "Action": [
        "ssm:UpdateInstanceInformation", "ssm:ListInstanceAssociations",
        "ssm:ListAssociations", "ssm:DescribeAssociation", "ssm:GetDocument",
        "ssm:DescribeDocument", "ssm:UpdateInstanceAssociationStatus",
        "ec2messages:AcknowledgeMessage", "ec2messages:DeleteMessage",
        "ec2messages:FailMessage", "ec2messages:GetEndpoint", "ec2messages:GetMessages",
        "ec2messages:SendReply", "ssmmessages:CreateControlChannel",
        "ssmmessages:CreateDataChannel", "ssmmessages:OpenControlChannel",
        "ssmmessages:OpenDataChannel",
    ]}],
}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _labels(*kinds: str) -> list[dict]:
    return [{"ResourceType": k, "Tags": [{"Key": "sim2real", "Value": CHECK}]} for k in kinds]


def _rfc4716(openssh_line: bytes, comment: str) -> bytes:
    """The SSH2 public key file form (RFC 4716) of an OpenSSH one-line public key."""
    body = openssh_line.split(b" ")[1].decode()
    lines = ["---- BEGIN SSH2 PUBLIC KEY ----", f'Comment: "{comment}"',
             *textwrap.wrap(body, 70), "---- END SSH2 PUBLIC KEY ----"]
    return ("\n".join(lines) + "\n").encode()


def _md5_colons(data: bytes) -> str:
    return ":".join(f"{b:02x}" for b in hashlib.md5(data).digest())


def _drop_role(iam, role: str, profile: str) -> None:
    """Detach and delete the instance profile, then the role and its inline policy."""
    for undo, code in (
        (lambda: iam.remove_role_from_instance_profile(InstanceProfileName=profile,
                                                       RoleName=role), "NoSuchEntity"),
        (lambda: iam.delete_instance_profile(InstanceProfileName=profile), "NoSuchEntity"),
        (lambda: iam.delete_role_policy(RoleName=role, PolicyName="agent"), "NoSuchEntity"),
        (lambda: iam.delete_role(RoleName=role), "NoSuchEntity"),
    ):
        _teardown(undo, code)()


def _drop_group(ec2, group: str) -> None:
    """Delete the security group, waiting out the terminated instance's interface release."""
    for attempt in range(10):
        try:
            ec2.delete_security_group(GroupId=group)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "InvalidGroup.NotFound":
                return
            if code != "DependencyViolation" or attempt == 9:
                raise
        time.sleep(min(2 ** attempt, 20))


def _drop_gateway(ec2, igw: str, vpc: str) -> None:
    _teardown(lambda: ec2.detach_internet_gateway(InternetGatewayId=igw, VpcId=vpc),
              "Gateway.NotAttached", "InvalidInternetGatewayID.NotFound")()
    _teardown(lambda: ec2.delete_internet_gateway(InternetGatewayId=igw),
              "InvalidInternetGatewayID.NotFound")()


def _described(ec2, iid: str) -> dict:
    """The instance as DescribeInstances returns it, polled until a new launch is visible."""
    deadline = time.monotonic() + 120
    while True:
        try:
            return ec2.describe_instances(InstanceIds=[iid])["Reservations"][0]["Instances"][0]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidInstanceID.NotFound":
                raise
            if time.monotonic() > deadline:
                raise AssertionError("the launched instance never became describable") from exc
        time.sleep(2)


def _terminate(ec2, iid: str) -> None:
    ec2.terminate_instances(InstanceIds=[iid])
    deadline = time.monotonic() + 600
    while True:
        state = _described(ec2, iid)
        if state["State"]["Name"] == "terminated":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"instance still {state['State']['Name']!r} after 600 s")
        time.sleep(2)


def _launch(ec2, *, profile: str, key: str, subnet: str, group: str) -> str:
    """Launch the instance, retrying only while the new instance profile is not yet visible."""
    for attempt in range(10):
        try:
            res = ec2.run_instances(
                ImageId=_IMAGE, InstanceType=_TYPE, MinCount=1, MaxCount=1, KeyName=key,
                IamInstanceProfile={"Name": profile},
                MetadataOptions={"HttpTokens": "required", "HttpEndpoint": "enabled"},
                NetworkInterfaces=[{"DeviceIndex": 0, "SubnetId": subnet, "Groups": [group],
                                    "AssociatePublicIpAddress": True}],
                TagSpecifications=_labels("instance", "volume", "network-interface"),
            )
            return res["Instances"][0]["InstanceId"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValue" or attempt == 9:
                raise
        time.sleep(min(2 * 2 ** attempt, 20))
    raise AssertionError("unreachable")


def _zone(ec2) -> str:
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_TYPE]}])["InstanceTypeOfferings"]}
    usable = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]},
                 {"Name": "zone-type", "Values": ["availability-zone"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert usable, f"no available zone offers {_TYPE}; offerings {sorted(offered)!r}"
    return usable[0]


def _managed(ssm, iid: str, budget_s: float) -> None:
    """Wait until the instance's agent reports Online to Systems Manager."""
    deadline = time.monotonic() + budget_s
    seen = None
    while True:
        info = ssm.describe_instance_information(
            Filters=[{"Key": "InstanceIds", "Values": [iid]}])["InstanceInformationList"]
        seen = info[0]["PingStatus"] if info else None
        if seen == "Online":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"the instance's agent never came Online; last {seen!r}")
        time.sleep(2)


def _run_shell(ssm, iid: str, command: str, budget_s: float) -> str:
    """Run one shell command through Run Command and return its standard output."""
    cid = ssm.send_command(InstanceIds=[iid], DocumentName="AWS-RunShellScript",
                           Parameters={"commands": [command]})["Command"]["CommandId"]
    assert re.fullmatch(r"[0-9a-f-]{36}", cid), f"command id is {cid!r}"
    deadline = time.monotonic() + budget_s
    while True:
        try:
            inv = ssm.get_command_invocation(CommandId=cid, InstanceId=iid)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvocationDoesNotExist":
                raise
            inv = {"Status": "Pending"}
        if inv["Status"] in ("Success", "Failed", "Cancelled", "TimedOut"):
            assert inv["Status"] == "Success", (
                f"the command ended {inv['Status']!r}: {inv.get('StandardErrorContent', '')!r}")
            return inv["StandardOutputContent"]
        if time.monotonic() > deadline:
            raise AssertionError(f"the command was still {inv['Status']!r} after {budget_s} s")
        time.sleep(2)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation",
      "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """An RSA public key imported in RFC 4716 form gets the MD5 fingerprint of its DER encoding,
    and an instance launched with it holds that key, in OpenSSH form, as its authorized key.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/create-key-pairs.html
    """
    ec2 = ctx.client("ec2")
    ssm = ctx.client("ssm")
    iam = ctx.client("iam")

    public = rsa.generate_private_key(public_exponent=65537, key_size=2048).public_key()
    openssh = public.public_bytes(serialization.Encoding.OpenSSH,
                                  serialization.PublicFormat.OpenSSH)
    der = public.public_bytes(serialization.Encoding.DER,
                              serialization.PublicFormat.SubjectPublicKeyInfo)
    body = openssh.split(b" ")[1].decode()

    key_name = ctx.unique_name("sim2real-xsvc-rfc4716-")
    imported = ec2.import_key_pair(KeyName=key_name,
                                   PublicKeyMaterial=_rfc4716(openssh, "rsa-2048"),
                                   TagSpecifications=_labels("key-pair"))
    ctx.on_cleanup(_teardown(lambda: ec2.delete_key_pair(KeyName=key_name),
                             "InvalidKeyPair.NotFound"))
    assert imported["KeyName"] == key_name, f"imported key is named {imported['KeyName']!r}"
    assert imported["KeyFingerprint"] == _md5_colons(der), (
        f"the RFC 4716 import's fingerprint is {imported['KeyFingerprint']!r}, "
        f"expected the MD5 of the DER public key {_md5_colons(der)!r}"
    )
    stored = ec2.describe_key_pairs(KeyNames=[key_name], IncludePublicKey=True)["KeyPairs"]
    assert len(stored) == 1, f"DescribeKeyPairs returned {len(stored)} key pairs"
    stored_parts = stored[0]["PublicKey"].split()
    assert stored_parts[:2] == ["ssh-rsa", body], (
        f"the stored public key reads back as {stored_parts[:1]!r} with a body that "
        f"{'matches' if stored_parts[1:2] == [body] else 'differs from'} the imported key"
    )

    role = ctx.unique_name("sim2real-xsvc-agent-")
    iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(_TRUST),
                    Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(lambda: _drop_role(iam, role, role))
    iam.put_role_policy(RoleName=role, PolicyName="agent", PolicyDocument=json.dumps(_AGENT))
    iam.create_instance_profile(InstanceProfileName=role,
                                Tags=[{"Key": "sim2real", "Value": CHECK}])
    iam.add_role_to_instance_profile(InstanceProfileName=role, RoleName=role)

    vpc = ec2.create_vpc(CidrBlock="10.62.0.0/16", TagSpecifications=_labels("vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    igw = ec2.create_internet_gateway(
        TagSpecifications=_labels("internet-gateway"))["InternetGateway"]["InternetGatewayId"]
    ctx.on_cleanup(lambda: _drop_gateway(ec2, igw, vpc))
    ec2.attach_internet_gateway(InternetGatewayId=igw, VpcId=vpc)
    main_table = ec2.describe_route_tables(Filters=[
        {"Name": "vpc-id", "Values": [vpc]},
        {"Name": "association.main", "Values": ["true"]}])["RouteTables"][0]["RouteTableId"]
    ec2.create_route(RouteTableId=main_table, DestinationCidrBlock="0.0.0.0/0", GatewayId=igw)
    subnet = ec2.create_subnet(VpcId=vpc, CidrBlock="10.62.1.0/24", AvailabilityZone=_zone(ec2),
                               TagSpecifications=_labels("subnet"))["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_subnet(SubnetId=subnet),
                             "InvalidSubnetID.NotFound"))
    group = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-xsvc-noingress-"), VpcId=vpc,
        Description="egress only, no inbound rules",
        TagSpecifications=_labels("security-group"))["GroupId"]
    ctx.on_cleanup(lambda: _drop_group(ec2, group))

    iid = _launch(ec2, profile=role, key=key_name, subnet=subnet, group=group)
    ctx.on_cleanup(lambda: _terminate(ec2, iid))
    assert re.fullmatch(r"i-[0-9a-f]{17}", iid), f"instance id is {iid!r}"
    launched = _described(ec2, iid)
    assert launched.get("KeyName") == key_name, (
        f"the instance carries key {launched.get('KeyName')!r}, expected the imported key")

    left = ctx.time_left()
    left = 1500.0 if left is None else left
    _managed(ssm, iid, max(60.0, min(900.0, left - 300)))
    out = _run_shell(ssm, iid, "cat /home/ec2-user/.ssh/authorized_keys", 300)
    entries = [line.split() for line in out.splitlines() if line.strip()]
    assert len(entries) == 1, f"authorized_keys holds {len(entries)} entries, expected one"
    assert entries[0][:2] == ["ssh-rsa", body], (
        f"the instance's authorized key is of type {entries[0][:1]!r} and its body "
        f"{'matches' if entries[0][1:2] == [body] else 'differs from'} the imported key"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
