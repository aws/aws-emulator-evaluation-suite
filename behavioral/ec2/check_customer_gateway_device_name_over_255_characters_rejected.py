"""customer-gateway-device-name-over-255-characters-rejected."""
from __future__ import annotations

import hashlib
import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "customer-gateway-device-name-over-255-characters-rejected"
GROUP = "validation"
SERVICES = ["ec2"]

_LIMIT = 255
_CGW_ID = re.compile(r"cgw-[0-9a-f]{8,17}")


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _addresses(seed: str) -> tuple[str, str]:
    """Two distinct RFC 5737 documentation addresses derived from the run's name."""
    octet = int(hashlib.sha256(seed.encode()).hexdigest(), 16) % 120 + 10
    return f"198.51.100.{octet}", f"198.51.100.{octet + 1}"


def _delete_gateway(ec2, gid: str) -> None:
    try:
        ec2.delete_customer_gateway(CustomerGatewayId=gid)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidCustomerGatewayID.NotFound":
            raise


def _by_address(ec2, address: str) -> list[dict]:
    return [
        g for g in ec2.describe_customer_gateways(
            Filters=[{"Name": "ip-address", "Values": [address]}]
        )["CustomerGateways"]
        if g["State"] != "deleted"
    ]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """CreateCustomerGateway accepts a DeviceName of exactly 255 characters and stores it whole,
    and refuses one of 256 characters without creating a gateway.
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-cgwdev")
    ok_ip, bad_ip = _addresses(name)
    labels = [{"ResourceType": "customer-gateway",
               "Tags": [{"Key": "sim2real", "Value": CHECK}, {"Key": "Name", "Value": name}]}]
    at_limit = (name + "-" + "d" * _LIMIT)[:_LIMIT]
    over_limit = at_limit + "x"

    made = ec2.create_customer_gateway(
        Type="ipsec.1", BgpAsn=65010, IpAddress=ok_ip, DeviceName=at_limit,
        TagSpecifications=labels,
    )["CustomerGateway"]
    gid = made["CustomerGatewayId"]
    ctx.on_cleanup(lambda g=gid: _delete_gateway(ec2, g))
    assert _CGW_ID.fullmatch(gid), f"customer gateway id {gid!r} is not of the form cgw-<hex>"

    read = ec2.describe_customer_gateways(CustomerGatewayIds=[gid])["CustomerGateways"]
    assert len(read) == 1, f"describing the new gateway by id returned {len(read)} entries"
    stored = read[0].get("DeviceName", "")
    assert stored == at_limit, (
        f"a {_LIMIT}-character DeviceName must be stored whole; read back {len(stored)} characters"
    )

    rejected_spec = [{"ResourceType": "customer-gateway",
                      "Tags": [{"Key": "sim2real", "Value": CHECK}, {"Key": "Name", "Value": name + "-x"}]}]
    try:
        got = _refusal(lambda: ec2.create_customer_gateway(
            Type="ipsec.1", BgpAsn=65010, IpAddress=bad_ip, DeviceName=over_limit,
            TagSpecifications=rejected_spec,
        ))
    finally:
        for g in _by_address(ec2, bad_ip):
            ctx.on_cleanup(lambda i=g["CustomerGatewayId"]: _delete_gateway(ec2, i))
    assert got == (
        "InvalidParameterValue",
        f"Value ({over_limit}) for parameter deviceName is invalid. Invalid Format.",
    ), (
        f"a {_LIMIT + 1}-character DeviceName gave {got!r}"
    )

    leaked = _by_address(ec2, bad_ip)
    assert leaked == [], f"the refused request left {len(leaked)} gateway(s) at its address"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
