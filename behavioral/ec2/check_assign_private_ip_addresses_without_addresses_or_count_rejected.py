"""assign-private-ip-addresses-without-addresses-or-count-rejected."""
from __future__ import annotations

import ipaddress
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "assign-private-ip-addresses-without-addresses-or-count-rejected"
GROUP = "secondary-addressing"
SERVICES = ["ec2"]

_ENI_GONE = "InvalidNetworkInterfaceID.NotFound"


def _refusal(fn):
    """The (code, message) ``fn`` raises; a call that succeeds fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but succeeded: {answer!r}")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_for(read, done, *, limit_s: float, what: str):
    """Read until ``done`` holds, at most ``limit_s`` seconds; raise naming the last read."""
    deadline = time.monotonic() + limit_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"timed out after {limit_s:.0f}s waiting for {what}; last read {value!r}")
        time.sleep(2.0)


def _held(ec2, nic: str) -> list[str]:
    found = ec2.describe_network_interfaces(NetworkInterfaceIds=[nic])["NetworkInterfaces"]
    assert len(found) == 1, f"describing {nic} by id returned {len(found)} interfaces"
    return sorted(a["PrivateIpAddress"] for a in found[0]["PrivateIpAddresses"])


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """AssignPrivateIpAddresses naming neither addresses nor a count is refused and adds nothing,
    while the same interface accepts a counted request whose address the interface then holds.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_AssignPrivateIpAddresses.html
    """
    ec2 = ctx.client("ec2")
    net = ctx.network()
    subnet_id = net.subnet_ids[0]
    subnet = ec2.describe_subnets(SubnetIds=[subnet_id])["Subnets"][0]
    block = ipaddress.ip_network(subnet["CidrBlock"])

    label = ctx.unique_name("sim2real-pipnone-")
    nic = ec2.create_network_interface(
        SubnetId=subnet_id,
        Description=label,
        TagSpecifications=[{
            "ResourceType": "network-interface",
            "Tags": [{"Key": "Name", "Value": label}, {"Key": "sim2real", "Value": CHECK}],
        }],
    )["NetworkInterface"]
    nic_id = nic["NetworkInterfaceId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_network_interface(NetworkInterfaceId=nic_id), _ENI_GONE))
    assert nic_id.startswith("eni-"), f"a network interface id starts with 'eni-'; got {nic_id!r}"
    primary = nic["PrivateIpAddress"]
    assert ipaddress.ip_address(primary) in block, f"primary {primary!r} lies outside {block}"

    got = _refusal(lambda: ec2.assign_private_ip_addresses(NetworkInterfaceId=nic_id))
    want = ("InvalidParameter", "One of privateIpAddressSet or privateIpAddressCount or ipv4PrefixSet "
            "or ipv4PrefixCount must be specified.")
    assert got == want, f"a request with no addresses and no count must be refused {want!r}; got {got!r}"

    after_refusal = _held(ec2, nic_id)
    assert after_refusal == [primary], (
        f"the refused request must leave only the primary {primary!r}; the interface holds {after_refusal!r}"
    )

    granted = ec2.assign_private_ip_addresses(NetworkInterfaceId=nic_id, SecondaryPrivateIpAddressCount=1)
    assert granted["NetworkInterfaceId"] == nic_id, (
        f"the answer names interface {granted.get('NetworkInterfaceId')!r}, not the one asked for"
    )
    picked = [a["PrivateIpAddress"] for a in granted["AssignedPrivateIpAddresses"]]
    assert len(picked) == 1, f"a count of 1 assigns exactly one address; the answer lists {picked!r}"
    secondary = picked[0]
    assert ipaddress.ip_address(secondary) in block and secondary != primary, (
        f"the chosen address {secondary!r} must be a new address inside the subnet {block}"
    )

    final = _wait_for(lambda: _held(ec2, nic_id), lambda held: len(held) == 2,
                      limit_s=60.0, what=f"{nic_id} to hold its primary and one secondary")
    assert final == sorted([primary, secondary]), (
        f"the interface must hold exactly {sorted([primary, secondary])!r}; it holds {final!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
