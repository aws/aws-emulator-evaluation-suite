"""ipv4-only-and-ipv6-only-subnets-mixed-rejected."""
from __future__ import annotations

import ipaddress
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ipv4-only-and-ipv6-only-subnets-mixed-rejected"
GROUP = "application-network"
SERVICES = ["ec2", "emr-serverless"]

RELEASE = "emr-7.14.0"


def _refusal(fn):
    """(code, message) of the ClientError ``fn()`` raises; an unexpected success fails."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message")
    raise AssertionError(f"expected the request to be refused, but it succeeded: {result!r}")


def _swallow(undo, *not_found):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _tagspec(kind, name):
    return [{"ResourceType": kind, "Tags": [{"Key": "Name", "Value": name},
                                            {"Key": "sim2real", "Value": CHECK}]}]


def _until(read, ok, what, budget_s):
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen within {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _app_state(emrs, app_id):
    try:
        return emrs.get_application(applicationId=app_id)["application"]["state"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return "TERMINATED"
        raise


def _drop_app(emrs, app_id):
    _swallow(lambda: emrs.delete_application(applicationId=app_id), "ResourceNotFoundException")()
    _until(lambda: _app_state(emrs, app_id), lambda s: s == "TERMINATED", "deletion", 300)


def _apps_named(emrs, name):
    found = []
    for page in emrs.get_paginator("list_applications").paginate():
        found += [a["id"] for a in page["applications"]
                  if a.get("name") == name and a["state"] != "TERMINATED"]
    return found


def _spark_app(emrs, name, subnets, sg_id):
    return emrs.create_application(
        name=name, releaseLabel=RELEASE, type="SPARK", clientToken=str(uuid.uuid4()),
        networkConfiguration={"subnetIds": subnets, "securityGroupIds": [sg_id]},
        tags={"sim2real": CHECK})


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """An application's subnets must share one addressing mode: an IPv6-only subnet joins a
    dual-stack one, and is refused beside an IPv4-only one.

    Reference: https://docs.aws.amazon.com/emr/latest/EMR-Serverless-UserGuide/ipv6-subnets.html
    """
    ec2 = ctx.client("ec2")
    emrs = ctx.client("emr-serverless")
    base = ctx.unique_name("sim2real-xsvc-emrs-mix-")

    vpc_id = ec2.create_vpc(CidrBlock="10.73.0.0/16", AmazonProvidedIpv6CidrBlock=True,
                            TagSpecifications=_tagspec("vpc", base))["Vpc"]["VpcId"]
    ctx.on_cleanup(_swallow(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    v6 = _until(lambda: [a for a in ec2.describe_vpcs(VpcIds=[vpc_id])["Vpcs"][0].get(
        "Ipv6CidrBlockAssociationSet", []) if a["Ipv6CidrBlockState"]["State"] == "associated"],
        bool, "the VPC's IPv6 block association", 120)
    blocks = ipaddress.ip_network(v6[0]["Ipv6CidrBlock"]).subnets(new_prefix=64)
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"])
    assert zones, "the Region reported no available Availability Zone"

    sg_id = ec2.create_security_group(GroupName=base, Description="sim2real emr serverless",
                                      VpcId=vpc_id,
                                      TagSpecifications=_tagspec("security-group", base))["GroupId"]
    ctx.on_cleanup(_swallow(lambda: ec2.delete_security_group(GroupId=sg_id),
                            "InvalidGroup.NotFound"))
    v4_only = ec2.create_subnet(VpcId=vpc_id, CidrBlock="10.73.1.0/24", AvailabilityZone=zones[0],
                                TagSpecifications=_tagspec("subnet", base))["Subnet"]["SubnetId"]
    ctx.on_cleanup(_swallow(lambda: ec2.delete_subnet(SubnetId=v4_only),
                            "InvalidSubnetID.NotFound"))
    dual = ec2.create_subnet(VpcId=vpc_id, CidrBlock="10.73.2.0/24", AvailabilityZone=zones[0],
                             Ipv6CidrBlock=str(next(blocks)),
                             TagSpecifications=_tagspec("subnet", base))["Subnet"]["SubnetId"]
    ctx.on_cleanup(_swallow(lambda: ec2.delete_subnet(SubnetId=dual), "InvalidSubnetID.NotFound"))
    v6_only = ec2.create_subnet(VpcId=vpc_id, Ipv6Native=True, Ipv6CidrBlock=str(next(blocks)),
                                AvailabilityZone=zones[0],
                                TagSpecifications=_tagspec("subnet", base))["Subnet"]["SubnetId"]
    ctx.on_cleanup(_swallow(lambda: ec2.delete_subnet(SubnetId=v6_only),
                            "InvalidSubnetID.NotFound"))
    for subnet in (dual, v6_only):
        ec2.modify_subnet_attribute(SubnetId=subnet, AssignIpv6AddressOnCreation={"Value": True})
    shape = {s["SubnetId"]: (bool(s.get("CidrBlock")), len(s.get("Ipv6CidrBlockAssociationSet", [])))
             for s in ec2.describe_subnets(SubnetIds=[v4_only, dual, v6_only])["Subnets"]}
    assert shape == {v4_only: (True, 0), dual: (True, 1), v6_only: (False, 1)}, (
        f"(has IPv4 block, IPv6 blocks) per subnet: {shape!r}")

    control = _spark_app(emrs, f"{base}-ok", [v6_only, dual], sg_id)
    ctx.on_cleanup(lambda: _drop_app(emrs, control["applicationId"]))
    _until(lambda: _app_state(emrs, control["applicationId"]), lambda s: s == "CREATED",
           "the IPv6-only plus dual-stack application reaching CREATED", 300)
    view = emrs.get_application(applicationId=control["applicationId"])["application"]
    assert sorted(view["networkConfiguration"]["subnetIds"]) == sorted([v6_only, dual]), (
        f"IPv6-only plus dual-stack application subnets: {view['networkConfiguration']!r}")

    refused_name = f"{base}-mixed"
    code, message = _refusal(lambda: _spark_app(emrs, refused_name, [v4_only, v6_only], sg_id))
    assert code == "ValidationException", f"IPv4-only beside IPv6-only gave {code!r}: {message!r}"
    assert message == (
        "The specified subnets have incompatible addressing types. IPv4-only and IPv6-only "
        "subnets cannot be used together because they do not share a common address family."
    ), f"IPv4-only beside IPv6-only said {message!r}"
    leaked = _apps_named(emrs, refused_name)
    for app_id in leaked:
        ctx.on_cleanup(lambda a=app_id: _drop_app(emrs, a))
    assert leaked == [], f"the refused request still created {len(leaked)} application(s)"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
