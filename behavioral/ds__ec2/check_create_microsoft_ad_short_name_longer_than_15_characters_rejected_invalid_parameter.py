"""create-microsoft-ad-short-name-longer-than-15-characters-rejected-invalid-parameter."""

from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "create-microsoft-ad-short-name-longer-than-15-characters-rejected-invalid-parameter"
GROUP = "create-microsoft-ad"
SERVICES = ["ds", "ec2"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A 16-character ShortName (over NetBIOS's 15) is refused InvalidParameterException;
    no directory of that name is listed after the refusal. Positive control: the subnets
    passed exist in EC2, so the refusal is isolated to the ShortName."""
    ds = ctx.client("ds")
    ec2 = ctx.client("ec2")
    net = _network(ctx, octet=189)
    s = net["subnets"]
    name = f"{ctx.unique_name('sim2realsn')}.test"
    vpc_settings = {"VpcId": net["vpc"], "SubnetIds": [s[0]["id"], s[1]["id"]]}
    code, msg, rid = _error(lambda: ds.create_microsoft_ad(
        Name=name, ShortName="S2RABCDEFGHIJKLM", Password=_PASSWORD, Edition="Standard",
        VpcSettings=vpc_settings))
    assert code == "InvalidParameterException", f"expected InvalidParameterException, got {code!r}: {msg}"
    want = (" Invalid directory short name. The short name must be between 1 and 15 characters, "
            "and can consist of alphanumeric characters and some special characters "
            "(! @ # $ % ^ & ( ) - _ ' { } or ~). The following special characters are not "
            "allowed: ^ \\ / : * ? \" < > . and |. The name cannot begin with a period. "
            f": RequestId: {rid}")
    assert msg == want, f"the refusal should explain the boundary exactly: expected {want!r}, got {msg!r}"
    real = [x for x in vpc_settings["SubnetIds"] if x.startswith("subnet-") and x in {t["id"] for t in s}]
    seen = ec2.describe_subnets(SubnetIds=real)["Subnets"] if real else []
    assert len(seen) == len(real), f"control: the real subnets {real} should all exist, EC2 sees {len(seen)}"
    names = [d["Name"] for d in ds.describe_directories().get("DirectoryDescriptions", [])]
    assert name not in names, f"a refused create still listed a directory named {name}"


# =====  self-contained plumbing below =====
#: Not a secret: the throwaway admin password of a directory this check deletes again.
_PASSWORD = "Sim2Real-Test-Passw0rd!"
#: How long a deleted directory may keep answering DescribeDirectories before teardown reports a leak.
_DIRECTORY_GONE_WAIT_S = 600
#: The shared window in which a VPC's subnets wait for a deleted directory's ENIs to go.
_NET_TEARDOWN_S = 600


def _error(fn) -> tuple[str, str, str]:
    """(code, message, request id) fn() raises; RAISES when the call succeeds, never returns a sentinel."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""),
                exc.response.get("ResponseMetadata", {}).get("RequestId", ""))
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


def _poll(probe, predicate, *, timeout_s=300.0, interval_s=5.0, description="condition"):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s; last observed {last!r}")


def _name_tag(ctx, resource_type: str) -> list[dict]:
    return [{"ResourceType": resource_type,
             "Tags": [{"Key": "Name", "Value": ctx.unique_name("sim2real-ds-")}]}]


def _network(ctx, *, octet: int = 178, extra_same_az: bool = False) -> dict:
    """A private VPC with one /24 subnet per available AZ (up to three), torn down LIFO.

    ``extra_same_az`` adds a second subnet in the first AZ for the same-AZ boundary.
    """
    ec2 = ctx.client("ec2")
    vpc_id = ec2.create_vpc(CidrBlock=f"10.{octet}.0.0/16",
                            TagSpecifications=_name_tag(ctx, "vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _delete_net(ec2, "delete_vpc", VpcId=vpc_id))
    ec2.get_waiter("vpc_available").wait(VpcIds=[vpc_id], WaiterConfig={"Delay": 1, "MaxAttempts": 60})
    azs = sorted(az["ZoneName"] for az in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]},
                 {"Name": "zone-type", "Values": ["availability-zone"]}])["AvailabilityZones"])
    assert len(azs) >= 2, f"region {ctx.region} has {len(azs)} available AZ(s); a directory needs 2"
    plan = [(az, f"10.{octet}.{i}.0/24") for i, az in enumerate(azs[:3])]
    if extra_same_az:
        plan.append((azs[0], f"10.{octet}.100.0/24"))
    subnets = []
    for az, cidr in plan:
        sid = ec2.create_subnet(VpcId=vpc_id, CidrBlock=cidr, AvailabilityZone=az,
                                TagSpecifications=_name_tag(ctx, "subnet"))["Subnet"]["SubnetId"]
        ctx.on_cleanup(lambda s=sid: _delete_net(ec2, "delete_subnet", SubnetId=s))
        subnets.append({"id": sid, "az": az, "cidr": cidr})
    return {"vpc": vpc_id, "subnets": subnets}


def _create_directory(ctx, net: dict, **extra) -> tuple[str, list[dict]]:
    """CreateMicrosoftAD (Standard) on two subnets in different AZs; delete registered at once.

    Real AWS can refuse one AZ as capacity constrained ("Failed to locate Availability Zone ...");
    that is placement, not the claim under test, so the next AZ pair is tried. Every other error
    propagates.
    """
    from botocore.exceptions import ClientError

    ds = ctx.client("ds")
    singles = [s for i, s in enumerate(net["subnets"])
               if s["az"] not in {t["az"] for t in net["subnets"][:i]}]
    pairs = [(singles[i], singles[j]) for i in range(len(singles)) for j in range(i + 1, len(singles))]
    params = {"Name": f"{ctx.unique_name('sim2realds')}.test", "Password": _PASSWORD,
              "Edition": "Standard"}
    params.update(extra)
    last = None
    for pair in pairs:
        try:
            directory_id = ds.create_microsoft_ad(
                VpcSettings={"VpcId": net["vpc"], "SubnetIds": [p["id"] for p in pair]},
                **params)["DirectoryId"]
        except ClientError as exc:
            if "Availability Zone" not in exc.response["Error"].get("Message", "") or \
                    "capacity" not in exc.response["Error"].get("Message", ""):
                raise
            last = exc
            continue
        ctx.on_cleanup(lambda: _drop_directory(ctx, directory_id))
        return directory_id, list(pair)
    raise AssertionError(f"no AZ pair of {net['subnets']} accepted the directory: {last}")


def _describe(ds, directory_id: str) -> dict:
    found = ds.describe_directories(DirectoryIds=[directory_id])["DirectoryDescriptions"]
    assert len(found) == 1, f"DescribeDirectories({directory_id}) returned {len(found)} records"
    return found[0]


def _past_requested(ds, directory_id: str) -> dict:
    """Poll past the seconds-long Requested stage to the durable one (Creating lasts 20+ minutes)."""
    return _poll(lambda: _describe(ds, directory_id), lambda d: d["Stage"] != "Requested",
                 timeout_s=180.0, interval_s=2.0, description=f"{directory_id} leaves Requested")


def _still_listed(ds, directory_id: str) -> bool:
    from botocore.exceptions import ClientError

    try:
        found = ds.describe_directories(DirectoryIds=[directory_id])["DirectoryDescriptions"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "EntityDoesNotExistException":
            return False
        raise
    return bool(found)


def _drop_directory(ctx, directory_id: str) -> None:
    """Teardown: delete, then wait until DescribeDirectories stops serving it; raise on a leak."""
    from botocore.exceptions import ClientError

    ds = ctx.client("ds")
    try:
        ds.delete_directory(DirectoryId=directory_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "EntityDoesNotExistException":
            raise RuntimeError(f"DeleteDirectory({directory_id}) raised {exc}") from exc
    deadline = time.monotonic() + _DIRECTORY_GONE_WAIT_S
    while time.monotonic() < deadline:
        if not _still_listed(ds, directory_id):
            return
        time.sleep(15)
    raise RuntimeError(
        f"directory {directory_id} still listed {_DIRECTORY_GONE_WAIT_S}s after delete"
    )


_NET_ENI_FILTER = {"VpcId": "vpc-id", "SubnetId": "subnet-id"}
_NET_DEADLINES: dict = {}


def _delete_net(client, op, **ident):
    """Delete a subnet/VPC once the directory's ENIs have left; DependencyViolation is retried.

    A deleted directory releases its ENIs asynchronously, so an immediate DeleteSubnet fails
    DependencyViolation. One window is shared by all of a check's network deletes.
    """
    from botocore.exceptions import ClientError

    held = _NET_DEADLINES.get(id(client))
    if held is None or held[0] is not client:
        held = _NET_DEADLINES[id(client)] = (client, time.monotonic() + _NET_TEARDOWN_S)
    deadline = held[1]
    flt = [{"Name": _NET_ENI_FILTER[k], "Values": [v]} for k, v in ident.items() if k in _NET_ENI_FILTER]
    while flt and client.describe_network_interfaces(Filters=flt)["NetworkInterfaces"] \
            and time.monotonic() < deadline:
        time.sleep(10)
    while True:
        try:
            return getattr(client, op)(**ident)
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code", "") != "DependencyViolation":
                raise
            if time.monotonic() >= deadline:
                raise RuntimeError(
                    f"{op}({ident}): DependencyViolation after {_NET_TEARDOWN_S}s"
                ) from exc
        time.sleep(10)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
