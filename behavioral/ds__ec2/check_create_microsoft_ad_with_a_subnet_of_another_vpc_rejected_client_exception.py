"""create-microsoft-ad-with-a-subnet-of-another-vpc-rejected-client-exception."""

from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "create-microsoft-ad-with-a-subnet-of-another-vpc-rejected-client-exception"
GROUP = "create-microsoft-ad-network"
SERVICES = ["ds", "ec2"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateMicrosoftAD naming VPC A with one subnet from VPC B is refused ClientException.

    Both subnets exist and sit in different AZs; the only fault is cross-VPC ownership, which the
    service checks against EC2. Positive control: EC2 reports each subnet in its own VPC.
    """
    ds = ctx.client("ds")
    ec2 = ctx.client("ec2")
    a = _network(ctx, octet=184)
    b = _network(ctx, octet=185)
    first = a["subnets"][0]
    foreign = next(x for x in b["subnets"] if x["az"] != first["az"])
    seen = {x["SubnetId"]: x["VpcId"] for x in
            ec2.describe_subnets(SubnetIds=[first["id"], foreign["id"]])["Subnets"]}
    assert seen == {first["id"]: a["vpc"], foreign["id"]: b["vpc"]}, f"control: EC2 places them as {seen}"
    name = f"{ctx.unique_name('sim2realrj')}.test"
    code, msg, rid = _error(lambda: ds.create_microsoft_ad(
        Name=name, Password=_PASSWORD, Edition="Standard",
        VpcSettings={"VpcId": a["vpc"], "SubnetIds": [first["id"], foreign["id"]]}))
    assert code == "ClientException", f"expected ClientException, got {code!r}: {msg}"
    want = f"Invalid subnet ID(s). Both subnets must belong to the specified VPC. : RequestId: {rid}"
    assert msg == want, f"the refusal should explain the boundary exactly: expected {want!r}, got {msg!r}"
    names = [d["Name"] for d in ds.describe_directories().get("DirectoryDescriptions", [])]
    assert name not in names, f"a refused create still listed a directory named {name}"


#: Not a secret: the throwaway admin password of a directory this check deletes again.
_PASSWORD = "Sim2Real-Test-Passw0rd!"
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
    ec2.get_waiter("vpc_available").wait(VpcIds=[vpc_id],
                                         WaiterConfig={"Delay": 1, "MaxAttempts": 120})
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
