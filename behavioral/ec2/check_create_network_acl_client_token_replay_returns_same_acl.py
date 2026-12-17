"""create-network-acl-client-token-replay-returns-same-acl."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-network-acl-client-token-replay-returns-same-acl"
GROUP = "idempotency"
SERVICES = ["ec2"]


def _refusal(call):
    """(code, message) of the refused call; a call that succeeds fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _custom_acls(ec2, vpc_id):
    found = ec2.describe_network_acls(
        Filters=[{"Name": "vpc-id", "Values": [vpc_id]}, {"Name": "default", "Values": ["false"]}]
    )["NetworkAcls"]
    return sorted(a["NetworkAclId"] for a in found)


def _acls_settle(ec2, vpc_id, want):
    """The VPC's custom ACL ids, re-read every 2 s for up to 60 s until they equal ``want``."""
    stop = time.monotonic() + 60
    while True:
        current = _custom_acls(ec2, vpc_id)
        if current == sorted(want) or time.monotonic() > stop:
            return current
        time.sleep(2)


def _vpc_visible(ec2, vpc_id):
    """Wait until the new VPC reads as available, so a create that names it can find it."""
    stop = time.monotonic() + 120
    while True:
        try:
            if ec2.describe_vpcs(VpcIds=[vpc_id])["Vpcs"][0]["State"] == "available":
                return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidVpcID.NotFound":
                raise
        if time.monotonic() > stop:
            raise AssertionError(f"VPC {vpc_id} did not read as available within 120s")
        time.sleep(2)


def _remove_acl(ec2, acl_id):
    try:
        ec2.delete_network_acl(NetworkAclId=acl_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidNetworkAclID.NotFound":
            raise


def _remove_vpc(ec2, vpc_id):
    try:
        ec2.delete_vpc(VpcId=vpc_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidVpcID.NotFound":
            raise


@tags("axis:happy-path", "cap:c1", "concern:representation", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateNetworkAcl repeated with the same ClientToken and parameters returns the first ACL and
    creates no second one; after the ACL is deleted, describing it by id is refused as not found.

    Reference: https://docs.aws.amazon.com/ec2/latest/devguide/ec2-api-idempotency.html
    """
    ec2 = ctx.client("ec2")
    label = ctx.unique_name("sim2real-naclreplay-")
    tags_spec = [{"ResourceType": "network-acl", "Tags": [{"Key": "Name", "Value": label}, {"Key": "sim2real", "Value": CHECK}]}]

    vpc_id = ec2.create_vpc(
        CidrBlock="10.91.0.0/16",
        TagSpecifications=[{"ResourceType": "vpc", "Tags": [{"Key": "Name", "Value": label}, {"Key": "sim2real", "Value": CHECK}]}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _remove_vpc(ec2, vpc_id))
    assert re.fullmatch(r"vpc-[0-9a-f]{8,17}", vpc_id), f"CreateVpc returned VpcId {vpc_id!r}, not a vpc- id"
    _vpc_visible(ec2, vpc_id)

    token = f"{label}-{uuid.uuid4().hex[:8]}"
    first = ec2.create_network_acl(VpcId=vpc_id, ClientToken=token, TagSpecifications=tags_spec)
    acl_id = first["NetworkAcl"]["NetworkAclId"]
    ctx.on_cleanup(lambda: _remove_acl(ec2, acl_id))
    assert re.fullmatch(r"acl-[0-9a-f]{8,17}", acl_id), f"CreateNetworkAcl returned NetworkAclId {acl_id!r}, not an acl- id"
    assert first["ClientToken"] == token, f"first create echoed token {first.get('ClientToken')!r}, sent {token!r}"

    second = ec2.create_network_acl(VpcId=vpc_id, ClientToken=token, TagSpecifications=tags_spec)
    replay_id = second["NetworkAcl"]["NetworkAclId"]
    if replay_id != acl_id:
        ctx.on_cleanup(lambda: _remove_acl(ec2, replay_id))
    assert replay_id == acl_id, f"the replay created {replay_id!r} instead of returning {acl_id!r}"
    assert second["ClientToken"] == token, f"replay echoed token {second.get('ClientToken')!r}, sent {token!r}"
    assert second["NetworkAcl"]["VpcId"] == vpc_id, f"replay names VPC {second['NetworkAcl']['VpcId']!r}"
    assert second["NetworkAcl"]["IsDefault"] is False, f"replayed ACL IsDefault {second['NetworkAcl']['IsDefault']!r}"

    # A list read can trail the create; wait for the one ACL to show, then require it alone.
    custom = _acls_settle(ec2, vpc_id, [acl_id])
    assert custom == [acl_id], f"the VPC holds custom ACLs {custom!r}; one create and one replay should leave only {acl_id!r}"

    described = ec2.describe_network_acls(NetworkAclIds=[acl_id])["NetworkAcls"][0]
    rules = sorted((e["RuleNumber"], e["Egress"], e["Protocol"], e["RuleAction"]) for e in described["Entries"])
    assert rules == [(32767, False, "-1", "deny"), (32767, True, "-1", "deny")], f"new ACL entries {rules!r}"
    tag_map = {t["Key"]: t["Value"] for t in described["Tags"]}
    assert tag_map == {"Name": label, "sim2real": CHECK}, f"replayed ACL tags {tag_map!r}"

    ec2.delete_network_acl(NetworkAclId=acl_id)
    remaining = _acls_settle(ec2, vpc_id, [])
    assert remaining == [], f"custom ACLs still listed after the delete: {remaining!r}"
    code, message = _refusal(lambda: ec2.describe_network_acls(NetworkAclIds=[acl_id]))
    assert code == "InvalidNetworkAclID.NotFound", f"describing the deleted ACL answered code {code!r}"
    assert message == f"The networkAcl ID '{acl_id}' does not exist", f"not-found message {message!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
