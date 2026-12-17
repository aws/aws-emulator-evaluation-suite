"""create-network-acl-client-token-reused-with-other-tags-rejected."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-network-acl-client-token-reused-with-other-tags-rejected"
GROUP = "idempotency"
SERVICES = ["ec2"]


def _acl_tags(label, stage):
    return [
        {
            "ResourceType": "network-acl",
            "Tags": [{"Key": "Name", "Value": label}, {"Key": "stage", "Value": stage}, {"Key": "sim2real", "Value": CHECK}],
        }
    ]


def _code_and_message(call):
    """Return the refusal as (code, message); raise if the call is accepted instead."""
    try:
        accepted = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"]
    raise AssertionError(f"expected a refusal, the call was accepted: {accepted!r}")


def _settled_acls(ec2, vpc_id, want):
    """Custom ACLs of the VPC, re-read for a bounded time until they equal ``want``."""
    stop = time.monotonic() + 60
    while True:
        rows = ec2.describe_network_acls(
            Filters=[{"Name": "vpc-id", "Values": [vpc_id]}, {"Name": "default", "Values": ["false"]}]
        )["NetworkAcls"]
        acls = {a["NetworkAclId"]: {t["Key"]: t["Value"] for t in a.get("Tags", [])} for a in rows}
        if sorted(acls) == sorted(want) or time.monotonic() > stop:
            return acls
        time.sleep(2)


def _await_vpc(ec2, vpc_id):
    """A just-created VPC can be unknown to the next call for a moment; read until it is available."""
    limit = time.monotonic() + 120
    state = None
    while True:
        try:
            state = ec2.describe_vpcs(VpcIds=[vpc_id])["Vpcs"][0]["State"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidVpcID.NotFound":
                raise
        if state == "available":
            return
        if time.monotonic() > limit:
            raise AssertionError(f"VPC {vpc_id} still {state!r} after 120s")
        time.sleep(2)


def _drop(call, gone):
    def undo():
        try:
            call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != gone:
                raise

    return undo


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateNetworkAcl reusing a ClientToken with different tags fails IdempotentParameterMismatch
    and creates nothing, while the same token with the original parameters returns the first ACL.

    Reference: https://docs.aws.amazon.com/ec2/latest/devguide/ec2-api-idempotency.html
    """
    ec2 = ctx.client("ec2")
    label = ctx.unique_name("sim2real-naclmismatch-")
    vpc_id = ec2.create_vpc(
        CidrBlock="10.94.0.0/16",
        TagSpecifications=[{"ResourceType": "vpc", "Tags": [{"Key": "Name", "Value": label}, {"Key": "sim2real", "Value": CHECK}]}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_drop(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    assert re.fullmatch(r"vpc-[0-9a-f]{8,17}", vpc_id), f"CreateVpc returned VpcId {vpc_id!r}, not a vpc- id"
    _await_vpc(ec2, vpc_id)

    token = uuid.uuid4().hex
    created = ec2.create_network_acl(VpcId=vpc_id, ClientToken=token, TagSpecifications=_acl_tags(label, "one"))
    acl_id = created["NetworkAcl"]["NetworkAclId"]
    ctx.on_cleanup(_drop(lambda: ec2.delete_network_acl(NetworkAclId=acl_id), "InvalidNetworkAclID.NotFound"))
    assert re.fullmatch(r"acl-[0-9a-f]{8,17}", acl_id), f"CreateNetworkAcl returned NetworkAclId {acl_id!r}, not an acl- id"
    before = _settled_acls(ec2, vpc_id, [acl_id])
    assert sorted(before) == [acl_id], f"after one create the VPC lists custom ACLs {sorted(before)!r}"

    refused = _code_and_message(
        lambda: ec2.create_network_acl(VpcId=vpc_id, ClientToken=token, TagSpecifications=_acl_tags(label, "two"))
    )
    assert refused == ("IdempotentParameterMismatch", f"Wrong arguments for request with token {token}"), f"reusing the token with other tags answered {refused!r}"

    after = _settled_acls(ec2, vpc_id, [acl_id])
    assert sorted(after) == [acl_id], f"the refused create left custom ACLs {sorted(after)!r}"
    assert after[acl_id]["stage"] == "one", f"the refused create changed the first ACL's tags to {after[acl_id]!r}"

    replay = ec2.create_network_acl(VpcId=vpc_id, ClientToken=token, TagSpecifications=_acl_tags(label, "one"))
    assert replay["NetworkAcl"]["NetworkAclId"] == acl_id, (
        f"the identical retry returned {replay['NetworkAcl']['NetworkAclId']!r}, not {acl_id!r}"
    )

    fresh = ec2.create_network_acl(VpcId=vpc_id, ClientToken=uuid.uuid4().hex, TagSpecifications=_acl_tags(label, "two"))
    fresh_id = fresh["NetworkAcl"]["NetworkAclId"]
    ctx.on_cleanup(_drop(lambda: ec2.delete_network_acl(NetworkAclId=fresh_id), "InvalidNetworkAclID.NotFound"))
    assert re.fullmatch(r"acl-[0-9a-f]{8,17}", fresh_id), f"the fresh-token create returned NetworkAclId {fresh_id!r}, not an acl- id"
    final = _settled_acls(ec2, vpc_id, [acl_id, fresh_id])
    assert sorted(final) == sorted([acl_id, fresh_id]), f"a new token with the second tags should add one ACL: {sorted(final)!r}"
    assert final[fresh_id]["stage"] == "two", f"the new ACL carries tags {final[fresh_id]!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
