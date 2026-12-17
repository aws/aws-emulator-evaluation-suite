"""assign-private-ip-addresses-prefixes-with-prefix-count-rejected."""
from __future__ import annotations

import ipaddress
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "assign-private-ip-addresses-prefixes-with-prefix-count-rejected"
GROUP = "prefix-delegation"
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


def _free_prefix(ec2, subnet_id: str, block) -> str:
    """A /28 of the subnet, from its top, that holds no address or prefix an interface uses."""
    taken: list = []
    pages = ec2.get_paginator("describe_network_interfaces").paginate(
        Filters=[{"Name": "subnet-id", "Values": [subnet_id]}])
    for page in pages:
        for nic in page["NetworkInterfaces"]:
            taken += [ipaddress.ip_network(a["PrivateIpAddress"]) for a in nic["PrivateIpAddresses"]]
            taken += [ipaddress.ip_network(p["Ipv4Prefix"]) for p in nic.get("Ipv4Prefixes", [])]
    # The subnet's first four and last addresses are reserved, so its top /28 is skipped.
    candidates = list(block.subnets(new_prefix=28))[-2:0:-1]
    for candidate in candidates:
        if not any(candidate.overlaps(t) for t in taken):
            return str(candidate)
    raise AssertionError(f"no free /28 left in {block}")


def _prefixes(ec2, nic: str) -> list[str]:
    found = ec2.describe_network_interfaces(NetworkInterfaceIds=[nic])["NetworkInterfaces"]
    assert len(found) == 1, f"describing {nic} by id returned {len(found)} interfaces"
    return sorted(p["Ipv4Prefix"] for p in found[0].get("Ipv4Prefixes", []))


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """AssignPrivateIpAddresses naming both Ipv4Prefixes and Ipv4PrefixCount is refused and delegates
    nothing, while the same prefix alone is delegated to the interface.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_AssignPrivateIpAddresses.html
    """
    ec2 = ctx.client("ec2")
    net = ctx.network()
    subnet_id = net.subnet_ids[0]
    block = ipaddress.ip_network(ec2.describe_subnets(SubnetIds=[subnet_id])["Subnets"][0]["CidrBlock"])

    label = ctx.unique_name("sim2real-pfxboth-")
    nic_id = ec2.create_network_interface(
        SubnetId=subnet_id,
        Description=label,
        TagSpecifications=[{
            "ResourceType": "network-interface",
            "Tags": [{"Key": "Name", "Value": label}, {"Key": "sim2real", "Value": CHECK}],
        }],
    )["NetworkInterface"]["NetworkInterfaceId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_network_interface(NetworkInterfaceId=nic_id), _ENI_GONE))
    assert nic_id.startswith("eni-"), f"a network interface id starts with 'eni-'; got {nic_id!r}"

    prefix = _free_prefix(ec2, subnet_id, block)
    got = _refusal(lambda: ec2.assign_private_ip_addresses(
        NetworkInterfaceId=nic_id, Ipv4Prefixes=[prefix], Ipv4PrefixCount=1))
    want = ("InvalidParameterCombination", "You may specify one and only one of privateIpAddressSet or "
            "secondaryPrivateIpAddressCount or ipv4Prefixes or ipv4PrefixCount, but not more than one of them.")
    assert got == want, f"prefixes together with a prefix count must be refused {want!r}; got {got!r}"

    after_refusal = _prefixes(ec2, nic_id)
    assert after_refusal == [], f"the refused request must delegate nothing; the interface holds {after_refusal!r}"

    granted = ec2.assign_private_ip_addresses(NetworkInterfaceId=nic_id, Ipv4Prefixes=[prefix])
    answered = sorted(p["Ipv4Prefix"] for p in granted.get("AssignedIpv4Prefixes", []))
    assert answered == [prefix], f"delegating {prefix!r} alone answers it back; got {answered!r}"

    final = _wait_for(lambda: _prefixes(ec2, nic_id), lambda held: held != [],
                      limit_s=60.0, what=f"{nic_id} to list the delegated prefix")
    assert final == [prefix], f"the interface must hold exactly [{prefix!r}]; it holds {final!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
