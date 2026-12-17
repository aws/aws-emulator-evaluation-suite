"""describe-vpn-concentrators-unissued-next-token-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-vpn-concentrators-unissued-next-token-rejected"
GROUP = "pagination"
SERVICES = ["ec2"]

_FLOOR = 200
_FORGED = "not-a-token"


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a call that succeeds raises instead."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _wait(read, done, what: str, budget_s: float):
    """Poll ``read()`` until ``done(value)``; raise naming ``what`` and the last value otherwise."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _paged(ec2, filters) -> list[dict]:
    """Every concentrator the filtered listing yields at the smallest page size, page by page."""
    items: list[dict] = []
    token = None
    for _ in range(20):
        req = {"Filters": filters, "MaxResults": _FLOOR}
        if token:
            req["NextToken"] = token
        page = ec2.describe_vpn_concentrators(**req)
        assert len(page["VpnConcentrators"]) <= _FLOOR, "a page held more than MaxResults items"
        items.extend(page["VpnConcentrators"])
        token = page.get("NextToken")
        if not token:
            return items
    raise AssertionError("the filtered listing still issued a NextToken after 20 pages")


def _tgw_state(ec2, tgw_id: str) -> str:
    found = ec2.describe_transit_gateways(TransitGatewayIds=[tgw_id])["TransitGateways"]
    return found[0]["State"] if found else "absent"


def _concentrator_state(ec2, vcn_id: str) -> str:
    try:
        found = ec2.describe_vpn_concentrators(VpnConcentratorIds=[vcn_id])["VpnConcentrators"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidVpnConcentratorId.NotFound":
            return "absent"
        raise
    return found[0]["State"] if found else "absent"


def _live_attachments(ec2, tgw_id: str) -> list[str]:
    """The ids of the gateway's attachments that are not yet deleted."""
    pages = ec2.get_paginator("describe_transit_gateway_attachments").paginate(
        Filters=[{"Name": "transit-gateway-id", "Values": [tgw_id]}])
    return [a["TransitGatewayAttachmentId"] for page in pages
            for a in page["TransitGatewayAttachments"] if a["State"] != "deleted"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DescribeVpnConcentrators pages a tag-filtered listing at its 200-item floor to the check's own
    concentrator, and refuses a NextToken it never issued with InvalidPaginationToken.
    """
    ec2 = ctx.client("ec2")
    marker = ctx.unique_name("sim2real-vcnpage-")
    tag_set = [{"Key": "Name", "Value": marker}, {"Key": "sim2real", "Value": marker}]

    tgw_id = ec2.create_transit_gateway(
        Description=marker,
        TagSpecifications=[{"ResourceType": "transit-gateway", "Tags": tag_set}],
    )["TransitGateway"]["TransitGatewayId"]

    def _drop_tgw(tid=tgw_id):
        _wait(lambda: _live_attachments(ec2, tid), lambda live: live == [],
              "every attachment of the transit gateway deleted", 400)
        try:
            ec2.delete_transit_gateway(TransitGatewayId=tid)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidTransitGatewayID.NotFound":
                raise

    ctx.on_cleanup(_drop_tgw)
    assert re.fullmatch(r"tgw-[0-9a-f]{8,17}", tgw_id), f"transit gateway id has shape {tgw_id!r}"
    _wait(lambda: _tgw_state(ec2, tgw_id), lambda s: s == "available",
          "transit gateway available", 600)

    vcn_id = ec2.create_vpn_concentrator(
        Type="ipsec.1", TransitGatewayId=tgw_id,
        TagSpecifications=[{"ResourceType": "vpn-concentrator", "Tags": tag_set}],
    )["VpnConcentrator"]["VpnConcentratorId"]

    def _drop_vcn(vid=vcn_id):
        if _concentrator_state(ec2, vid) not in ("deleted", "absent"):
            try:
                ec2.delete_vpn_concentrator(VpnConcentratorId=vid)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "InvalidVpnConcentratorId.NotFound":
                    raise
        _wait(lambda: _concentrator_state(ec2, vid), lambda s: s in ("deleted", "absent"),
              "concentrator deleted", 400)

    ctx.on_cleanup(_drop_vcn)
    assert re.fullmatch(r"vcn-[0-9a-f]{8,17}", vcn_id), f"concentrator id has shape {vcn_id!r}"
    _wait(lambda: _concentrator_state(ec2, vcn_id), lambda s: s == "available",
          "concentrator available", 900)

    filters = [{"Name": "tag:sim2real", "Values": [marker]}]
    listed = _wait(lambda: _paged(ec2, filters), lambda items: len(items) > 0,
                   "the tag-filtered listing serving the concentrator", 60)
    ids = [c["VpnConcentratorId"] for c in listed]
    assert ids == [vcn_id], f"the paged listing yielded {len(ids)} ids, expected the one concentrator"
    assert listed[0]["TransitGatewayId"] == tgw_id, "the listed concentrator names another gateway"

    code, message = _refusal(lambda: ec2.describe_vpn_concentrators(
        Filters=filters, MaxResults=_FLOOR, NextToken=_FORGED))
    assert (code, message) == ("InvalidPaginationToken", "The provided NextToken is invalid"), (
        f"an unissued NextToken was refused with {code!r}: {message!r}"
    )

    again = [c["VpnConcentratorId"] for c in _paged(ec2, filters)]
    assert again == [vcn_id], f"after the refusal the listing yielded {len(again)} ids, expected one"

    _drop_vcn()
    left = [c["VpnConcentratorId"] for c in _paged(ec2, filters) if c["State"] != "deleted"]
    assert left == [], f"{len(left)} concentrator(s) still listed as live after the delete"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
