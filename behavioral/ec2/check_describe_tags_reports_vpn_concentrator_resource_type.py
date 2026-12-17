"""describe-tags-reports-vpn-concentrator-resource-type."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-tags-reports-vpn-concentrator-resource-type"
GROUP = "tagging"
SERVICES = ["ec2"]


def _wait_for(read, done, what: str, budget_s: float, pause_cap: float = 2.0):
    """Poll ``read`` until ``done(value)``; raise with the last value when the budget runs out."""
    deadline = time.monotonic() + budget_s
    pause = 1.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s:.0f}s; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 2, pause_cap)


def _tags_of(ec2, resource_id: str, extra=()) -> set:
    filters = [{"Name": "resource-id", "Values": [resource_id]}, *extra]
    found = set()
    for page in ec2.get_paginator("describe_tags").paginate(Filters=filters):
        for t in page["Tags"]:
            found.add((t["ResourceId"], t["ResourceType"], t["Key"], t["Value"]))
    return found


def _tgw_state(ec2, tgw_id: str) -> str:
    found = ec2.describe_transit_gateways(TransitGatewayIds=[tgw_id])["TransitGateways"]
    return found[0]["State"] if found else "absent"


def _concentrator_state(ec2, vcn_id: str) -> str:
    try:
        found = ec2.describe_vpn_concentrators(VpnConcentratorIds=[vcn_id])["VpnConcentrators"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidVpnConcentratorID.NotFound":
            return "deleted"
        raise
    return found[0]["State"] if found else "deleted"


def _drop_concentrator(ec2, vcn_id: str, budget_s: float) -> None:
    """Delete the concentrator, retrying while it is still settling, and wait until it is gone."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    for _ in range(10):
        try:
            ec2.delete_vpn_concentrator(VpnConcentratorId=vcn_id)
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "InvalidVpnConcentratorID.NotFound":
                return
            if code != "IncorrectState" or time.monotonic() > deadline:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 30.0)
    _wait_for(lambda: _concentrator_state(ec2, vcn_id), lambda s: s == "deleted",
              f"concentrator {vcn_id} deletion", max(30.0, deadline - time.monotonic()), 15.0)


def _drop_tgw(ec2, tgw_id: str, budget_s: float) -> None:
    """Delete the transit gateway once every attachment on it has finished deleting."""
    deadline = time.monotonic() + budget_s

    def attachments_gone():
        atts = ec2.describe_transit_gateway_attachments(
            Filters=[{"Name": "transit-gateway-id", "Values": [tgw_id]}]
        )["TransitGatewayAttachments"]
        return [a["State"] for a in atts if a["State"] != "deleted"]

    _wait_for(attachments_gone, lambda left: left == [], f"attachments on {tgw_id} deleting",
              budget_s, 15.0)
    try:
        ec2.delete_transit_gateway(TransitGatewayId=tgw_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidTransitGatewayID.NotFound":
            raise
    _wait_for(lambda: _tgw_state(ec2, tgw_id), lambda s: s in ("deleted", "absent"),
              f"transit gateway {tgw_id} deletion", max(30.0, deadline - time.monotonic()), 15.0)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DescribeTags reports a Site-to-Site VPN Concentrator's tags with ResourceType
    "vpn-concentrator", for tags set at creation and by CreateTags, and drops a deleted tag.
    """
    ec2 = ctx.client("ec2")
    label = ctx.unique_name("sim2real-vcn-tags-")
    left = ctx.time_left()
    left = 1500.0 if left is None else left

    tgw_id = ec2.create_transit_gateway(
        Description=label,
        TagSpecifications=[{"ResourceType": "transit-gateway",
                            "Tags": [{"Key": "sim2real", "Value": label}]}],
    )["TransitGateway"]["TransitGatewayId"]
    ctx.on_cleanup(lambda tid=tgw_id: _drop_tgw(ec2, tid, 780.0))
    assert re.fullmatch(r"tgw-[0-9a-f]{8,17}", tgw_id), f"transit gateway id {tgw_id!r}"
    _wait_for(lambda: _tgw_state(ec2, tgw_id), lambda s: s == "available",
              "transit gateway becoming available", max(60.0, min(600.0, left - 700.0)), 15.0)

    vcn = ec2.create_vpn_concentrator(
        Type="ipsec.1",
        TransitGatewayId=tgw_id,
        TagSpecifications=[{"ResourceType": "vpn-concentrator",
                            "Tags": [{"Key": "sim2real", "Value": label},
                                     {"Key": "site-group", "Value": "branch-west"}]}],
    )["VpnConcentrator"]
    vcn_id = vcn["VpnConcentratorId"]
    ctx.on_cleanup(lambda vid=vcn_id: _drop_concentrator(ec2, vid, 300.0))
    assert re.fullmatch(r"vcn-[0-9a-f]{8,17}", vcn_id), f"concentrator id {vcn_id!r}"

    ec2.create_tags(Resources=[vcn_id], Tags=[{"Key": "cost-center", "Value": "netops"}])
    want = {
        (vcn_id, "vpn-concentrator", "sim2real", label),
        (vcn_id, "vpn-concentrator", "site-group", "branch-west"),
        (vcn_id, "vpn-concentrator", "cost-center", "netops"),
    }
    seen = _wait_for(lambda: _tags_of(ec2, vcn_id), lambda s: s == want,
                     "DescribeTags listing the three concentrator tags", 60.0)
    assert seen == want, f"DescribeTags for the concentrator returned {sorted(seen)!r}"

    by_type = _tags_of(ec2, vcn_id, [{"Name": "resource-type", "Values": ["vpn-concentrator"]}])
    assert by_type == want, f"the resource-type filter vpn-concentrator returned {sorted(by_type)!r}"
    other_type = _tags_of(ec2, vcn_id, [{"Name": "resource-type", "Values": ["vpn-connection"]}])
    assert other_type == set(), f"the resource-type filter vpn-connection returned {sorted(other_type)!r}"

    described = ec2.describe_vpn_concentrators(VpnConcentratorIds=[vcn_id])["VpnConcentrators"]
    assert len(described) == 1, f"DescribeVpnConcentrators returned {len(described)} entries"
    resource_tags = {(t["Key"], t["Value"]) for t in described[0].get("Tags", [])}
    assert resource_tags == {(k, v) for _, _, k, v in want}, (
        f"the concentrator's own Tags were {sorted(resource_tags)!r}"
    )

    ec2.delete_tags(Resources=[vcn_id], Tags=[{"Key": "site-group"}])
    remaining = want - {(vcn_id, "vpn-concentrator", "site-group", "branch-west")}
    seen = _wait_for(lambda: _tags_of(ec2, vcn_id), lambda s: s == remaining,
                     "DescribeTags dropping the deleted site-group tag", 60.0)
    assert seen == remaining, f"after DeleteTags DescribeTags returned {sorted(seen)!r}"

    # Deleted here rather than in teardown: its attachment drains for minutes before the
    # transit gateway can go.
    _drop_concentrator(ec2, vcn_id, 600.0)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
