"""network-update-refused-for-unknown-directory-id."""
from __future__ import annotations

import ipaddress
import itertools
import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "network-update-refused-for-unknown-directory-id"
GROUP = "error-semantics"
SERVICES = ["ds"]

_GONE = {"EntityDoesNotExistException", "DirectoryDoesNotExistException"}


def _poll(ctx, read, until, label: str, step_s: float):
    """Read until ``until(value)`` holds, backing off from 2 s to ``step_s`` within the time left."""
    stop = time.monotonic() + max(60.0, ctx.time_left() - 1200.0)
    pause = 2.0
    while True:
        value = read()
        if until(value):
            return value
        assert time.monotonic() < stop, f"{label}: still {value!r}"
        time.sleep(pause)
        pause = min(pause * 2.0, step_s)


def _drop_directory(ds, directory_id: str) -> None:
    """Delete the directory once it is settled and wait until it is gone."""
    stop = time.monotonic() + 1500.0
    pause = 2.0
    while time.monotonic() < stop:
        try:
            listed = ds.describe_directories(DirectoryIds=[directory_id])["DirectoryDescriptions"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] in _GONE:
                return
            raise
        if not listed:
            return
        if listed[0]["Stage"] in ("Active", "Failed", "Impaired", "Inoperable"):
            try:
                ds.delete_directory(DirectoryId=directory_id)
            except ClientError as exc:
                if exc.response["Error"]["Code"] in _GONE:
                    return
                raise
        time.sleep(pause)
        pause = min(pause * 2.0, 30.0)
    raise AssertionError(f"directory {directory_id} was not deleted within 1500 s")


def _drop_network(delete) -> None:
    """Delete a subnet or VPC, retrying while a deleted directory still holds interfaces."""
    pause = 2.0
    for attempt in range(12):
        try:
            delete()
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "DependencyViolation" or attempt == 11:
                raise
        time.sleep(pause)
        pause = min(pause * 2.0, 60.0)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A Dual-stack network update is accepted for a live Managed Microsoft AD and refused as
    DirectoryDoesNotExistException for a well-formed directory id that names no directory.

    Reference: https://docs.aws.amazon.com/directoryservice/latest/devguide/API_UpdateDirectorySetup.html
    """
    ds = ctx.client("ds")
    ec2 = ctx.client("ec2")
    label = [{"Key": "sim2real", "Value": CHECK}]

    vpc_id = ec2.create_vpc(
        CidrBlock="10.83.0.0/16",
        AmazonProvidedIpv6CidrBlock=True,
        TagSpecifications=[{"ResourceType": "vpc", "Tags": label}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _drop_network(lambda: ec2.delete_vpc(VpcId=vpc_id)))
    associated = _poll(
        ctx,
        lambda: [
            a for a in ec2.describe_vpcs(VpcIds=[vpc_id])["Vpcs"][0].get("Ipv6CidrBlockAssociationSet", [])
            if a["Ipv6CidrBlockState"]["State"] == "associated"
        ],
        bool, "IPv6 block association", 5.0,
    )
    block6 = ipaddress.ip_network(associated[0]["Ipv6CidrBlock"])
    zones = sorted(
        z["ZoneName"] for z in ec2.describe_availability_zones(
            Filters=[{"Name": "zone-type", "Values": ["availability-zone"]}, {"Name": "state", "Values": ["available"]}]
        )["AvailabilityZones"]
    )[:6]
    subnets = []
    for zone, v4, v6 in zip(
        zones, ipaddress.ip_network("10.83.0.0/16").subnets(new_prefix=24), block6.subnets(new_prefix=64)
    ):
        subnet = ec2.create_subnet(
            VpcId=vpc_id, CidrBlock=str(v4), Ipv6CidrBlock=str(v6), AvailabilityZone=zone,
            TagSpecifications=[{"ResourceType": "subnet", "Tags": label}],
        )["Subnet"]["SubnetId"]
        ctx.on_cleanup(lambda s=subnet: _drop_network(lambda: ec2.delete_subnet(SubnetId=s)))
        subnets.append(subnet)

    live = None
    for pair in itertools.combinations(subnets, 2):
        try:
            live = ds.create_microsoft_ad(
                Name=f"{ctx.unique_name('sim2real-nu')}.example.com",
                ShortName="NU" + secrets.token_hex(4).upper(),
                Password="Kp4!" + secrets.token_urlsafe(14) + "w2",
                VpcSettings={"VpcId": vpc_id, "SubnetIds": list(pair)},
                Edition="Standard",
                Tags=label,
            )["DirectoryId"]
            break
        except ClientError as exc:
            error = exc.response["Error"]
            if "zone" not in error.get("Message", "").lower():
                raise
    assert live is not None, f"no pair of the subnets {subnets!r} was accepted for a directory"
    ctx.on_cleanup(lambda: _drop_directory(ds, live))
    def live_state() -> dict:
        found = ds.describe_directories(DirectoryIds=[live])["DirectoryDescriptions"][0]
        assert found["Stage"] not in ("Failed", "Impaired", "Inoperable"), (
            f"the new directory reached {found['Stage']!r} instead of Active"
        )
        return found

    before = _poll(ctx, live_state, lambda d: d["Stage"] == "Active", "the new directory Active", 60.0)
    assert before["Stage"] == "Active", f"stage before the network update: {before['Stage']!r}"
    ipv4_before = sorted(before["DnsIpAddrs"])
    assert len(ipv4_before) == 2, f"IPv4 DNS addresses of the new directory: {ipv4_before!r}"

    def dual_stack(directory_id: str):
        return ds.update_directory_setup(
            DirectoryId=directory_id, UpdateType="NETWORK", NetworkUpdateSettings={"NetworkType": "Dual-stack"}
        )

    dual_stack(live)

    unknown = "d-" + secrets.token_hex(5)
    try:
        dual_stack(unknown)
    except ClientError as exc:
        code, message = exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    else:
        raise AssertionError(f"the network update for {unknown}, which names no directory, was accepted")
    assert code == "DirectoryDoesNotExistException", f"refusal for {unknown}: {code!r} {message!r}"
    text, marker, _ = message.partition(" : RequestId: ")
    assert marker and text == f"Directory: '{unknown}' does not exist.", f"refusal message for {unknown}: {message!r}"
    try:
        ds.describe_directories(DirectoryIds=[unknown])
    except ClientError as exc:
        code, message = exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    else:
        raise AssertionError(f"a read of {unknown} after the refused update found a directory")
    assert code == "EntityDoesNotExistException", f"read of {unknown}: {code!r} {message!r}"
    text, marker, _ = message.partition(" : RequestId: ")
    assert marker and text == f"Invalid directory ID(s): {unknown}.", f"read message for {unknown}: {message!r}"

    updated = _poll(
        ctx, live_state,
        lambda d: d["Stage"] == "Active" and d.get("NetworkType") == "Dual-stack" and bool(d.get("DnsIpv6Addrs")),
        "the live directory Active on Dual-stack", 60.0,
    )
    ipv6 = [ipaddress.ip_address(a) for a in updated["DnsIpv6Addrs"]]
    assert len(ipv6) == 2 and all(a.version == 6 and a in block6 for a in ipv6), (
        f"IPv6 DNS addresses after the update, against the VPC block {block6}: {ipv6!r}"
    )
    assert sorted(updated["DnsIpAddrs"]) == ipv4_before, (
        f"IPv4 DNS addresses changed by the update: {ipv4_before!r} -> {sorted(updated['DnsIpAddrs'])!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
