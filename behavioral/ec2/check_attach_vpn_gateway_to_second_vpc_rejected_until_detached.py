"""attach-vpn-gateway-to-second-vpc-rejected-until-detached."""

from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "attach-vpn-gateway-to-second-vpc-rejected-until-detached"
GROUP = "site-to-site-vpn"
SERVICES = ["ec2"]


def _refusal(call):
    """Return (code, message) of the ClientError ``call`` raises; a success is a failure."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _teardown(undo, *not_found):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _poll(read, done, what, *, budget_s):
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s}s; last {value!r}")
        time.sleep(2)


def _attachments(ec2, vgw_id):
    """{vpc id: state} for every attachment record the gateway lists."""
    gw = ec2.describe_vpn_gateways(VpnGatewayIds=[vgw_id])["VpnGateways"][0]
    return {a["VpcId"]: a["State"] for a in gw.get("VpcAttachments", [])}


def _vpc(ctx, ec2, cidr, label):
    vpc_id = ec2.create_vpc(
        CidrBlock=cidr,
        TagSpecifications=[{"ResourceType": "vpc", "Tags": [{"Key": "sim2real", "Value": label}]}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda v=vpc_id: ec2.delete_vpc(VpcId=v), "InvalidVpcID.NotFound"))
    assert re.fullmatch(r"vpc-[0-9a-f]{8,17}", vpc_id), f"VpcId form: {vpc_id!r}"
    return vpc_id


def _detach_settled(ec2, vgw_id, vpc_id):
    """Detach the gateway from ``vpc_id`` if still attached, then wait for detached."""
    if _attachments(ec2, vgw_id).get(vpc_id) in ("attaching", "attached"):
        ec2.detach_vpn_gateway(VpnGatewayId=vgw_id, VpcId=vpc_id)
    _poll(lambda: _attachments(ec2, vgw_id).get(vpc_id, "detached"),
          lambda s: s == "detached", f"gateway detached from {vpc_id}", budget_s=400)


@tags(
    "axis:rejection",
    "cap:c1",
    "cap:c4",
    "concern:negative-classes",
    "concern:representation",
    "plane:control",
)
def run(ctx) -> None:
    """A virtual private gateway attaches to one VPC at a time: attaching it to a second VPC is
    refused and leaves the first attachment alone, and once detached it attaches to the second.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_AttachVpnGateway.html
    """
    ec2 = ctx.client("ec2")
    label = ctx.unique_name("sim2real-vgw-one-")
    first_vpc = _vpc(ctx, ec2, "10.71.0.0/16", label)
    second_vpc = _vpc(ctx, ec2, "10.72.0.0/16", label)

    vgw_id = ec2.create_vpn_gateway(
        Type="ipsec.1",
        TagSpecifications=[{"ResourceType": "vpn-gateway", "Tags": [{"Key": "sim2real", "Value": label}]}],
    )["VpnGateway"]["VpnGatewayId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpn_gateway(VpnGatewayId=vgw_id),
                             "InvalidVpnGatewayID.NotFound"))
    assert re.fullmatch(r"vgw-[0-9a-f]{8,17}", vgw_id), f"VpnGatewayId form: {vgw_id!r}"
    _poll(lambda: ec2.describe_vpn_gateways(VpnGatewayIds=[vgw_id])["VpnGateways"][0]["State"],
          lambda s: s == "available", "virtual private gateway available", budget_s=120)

    ec2.attach_vpn_gateway(VpnGatewayId=vgw_id, VpcId=first_vpc)
    ctx.on_cleanup(lambda: _detach_settled(ec2, vgw_id, first_vpc))
    _poll(lambda: _attachments(ec2, vgw_id).get(first_vpc), lambda s: s == "attached",
          "first VPC attached", budget_s=300)

    code, message = _refusal(lambda: ec2.attach_vpn_gateway(VpnGatewayId=vgw_id, VpcId=second_vpc))
    assert (code, message) == (
        "InvalidVpnGatewayState",
        "VpnGateway is not in the correct state",
    ), f"attaching to a second VPC answered {(code, message)!r}"
    after = [_attachments(ec2, vgw_id) for _ in range(3)]
    assert all(a.get(first_vpc) == "attached" and second_vpc not in a for a in after), (
        f"the refused attach changed the gateway's attachments: {after!r}"
    )

    ec2.detach_vpn_gateway(VpnGatewayId=vgw_id, VpcId=first_vpc)
    _detach_settled(ec2, vgw_id, first_vpc)

    resp = ec2.attach_vpn_gateway(VpnGatewayId=vgw_id, VpcId=second_vpc)
    ctx.on_cleanup(lambda: _detach_settled(ec2, vgw_id, second_vpc))
    assert resp["VpcAttachment"]["VpcId"] == second_vpc, (
        f"attach answered for another VPC: {resp['VpcAttachment']!r}"
    )
    final = _poll(lambda: _attachments(ec2, vgw_id), lambda a: a.get(second_vpc) == "attached",
                  "second VPC attached", budget_s=300)
    assert final.get(first_vpc, "detached") == "detached", (
        f"the first VPC's attachment reads {final.get(first_vpc)!r} after detaching"
    )
    _detach_settled(ec2, vgw_id, second_vpc)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
