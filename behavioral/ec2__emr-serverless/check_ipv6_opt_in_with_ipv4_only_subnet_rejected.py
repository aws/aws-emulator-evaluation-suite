"""ipv6-opt-in-with-ipv4-only-subnet-rejected."""
from __future__ import annotations

import ipaddress
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ipv6-opt-in-with-ipv4-only-subnet-rejected"
GROUP = "application-network"
SERVICES = ["ec2", "emr-serverless"]

RELEASE = "emr-7.14.0"
IPV6_FLAG = "spark.emr-serverless.networking.ipv6.enabled"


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


def _spark_app(emrs, name, subnet, sg_id):
    return emrs.create_application(
        name=name, releaseLabel=RELEASE, type="SPARK", clientToken=str(uuid.uuid4()),
        networkConfiguration={"subnetIds": [subnet], "securityGroupIds": [sg_id]},
        runtimeConfiguration=[{"classification": "spark-defaults",
                               "properties": {IPV6_FLAG: "true"}}],
        tags={"sim2real": CHECK})


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """The Spark IPv6 opt-in is accepted with a dual-stack subnet and refused with an IPv4-only
    one, since the opt-in needs IPv6 addressing in every subnet the application uses.

    Reference: https://docs.aws.amazon.com/emr/latest/EMR-Serverless-UserGuide/ipv6-subnets.html
    """
    ec2 = ctx.client("ec2")
    emrs = ctx.client("emr-serverless")
    base = ctx.unique_name("sim2real-xsvc-emrs-v6opt-")

    vpc_id = ec2.create_vpc(CidrBlock="10.72.0.0/16", AmazonProvidedIpv6CidrBlock=True,
                            TagSpecifications=_tagspec("vpc", base))["Vpc"]["VpcId"]
    ctx.on_cleanup(_swallow(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    v6 = _until(lambda: [a for a in ec2.describe_vpcs(VpcIds=[vpc_id])["Vpcs"][0].get(
        "Ipv6CidrBlockAssociationSet", []) if a["Ipv6CidrBlockState"]["State"] == "associated"],
        bool, "the VPC's IPv6 block association", 120)
    block = next(ipaddress.ip_network(v6[0]["Ipv6CidrBlock"]).subnets(new_prefix=64))
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"])
    assert zones, "the Region reported no available Availability Zone"

    sg_id = ec2.create_security_group(GroupName=base, Description="sim2real emr serverless",
                                      VpcId=vpc_id,
                                      TagSpecifications=_tagspec("security-group", base))["GroupId"]
    ctx.on_cleanup(_swallow(lambda: ec2.delete_security_group(GroupId=sg_id),
                            "InvalidGroup.NotFound"))
    v4_only = ec2.create_subnet(VpcId=vpc_id, CidrBlock="10.72.1.0/24", AvailabilityZone=zones[0],
                                TagSpecifications=_tagspec("subnet", base))["Subnet"]["SubnetId"]
    ctx.on_cleanup(_swallow(lambda: ec2.delete_subnet(SubnetId=v4_only),
                            "InvalidSubnetID.NotFound"))
    dual = ec2.create_subnet(VpcId=vpc_id, CidrBlock="10.72.2.0/24", AvailabilityZone=zones[0],
                             Ipv6CidrBlock=str(block),
                             TagSpecifications=_tagspec("subnet", base))["Subnet"]["SubnetId"]
    ctx.on_cleanup(_swallow(lambda: ec2.delete_subnet(SubnetId=dual), "InvalidSubnetID.NotFound"))
    ec2.modify_subnet_attribute(SubnetId=dual, AssignIpv6AddressOnCreation={"Value": True})
    shape = ec2.describe_subnets(SubnetIds=[v4_only, dual])["Subnets"]
    v6_sets = {s["SubnetId"]: len(s.get("Ipv6CidrBlockAssociationSet", [])) for s in shape}
    assert v6_sets == {v4_only: 0, dual: 1}, f"IPv6 blocks per subnet: {v6_sets!r}"

    control_name = f"{base}-ok"
    control = _spark_app(emrs, control_name, dual, sg_id)
    ctx.on_cleanup(lambda: _drop_app(emrs, control["applicationId"]))
    _until(lambda: _app_state(emrs, control["applicationId"]), lambda s: s == "CREATED",
           "the dual-stack application reaching CREATED", 300)
    view = emrs.get_application(applicationId=control["applicationId"])["application"]
    assert view["networkConfiguration"]["subnetIds"] == [dual], (
        f"dual-stack application subnets: {view['networkConfiguration']!r}")
    props = {c["classification"]: c.get("properties", {}) for c in view.get("runtimeConfiguration", [])}
    assert props.get("spark-defaults", {}).get(IPV6_FLAG) == "true", (
        f"dual-stack application runtimeConfiguration: {view.get('runtimeConfiguration')!r}")

    refused_name = f"{base}-v4"
    code, message = _refusal(lambda: _spark_app(emrs, refused_name, v4_only, sg_id))
    assert code == "ValidationException", f"IPv6 opt-in on an IPv4-only subnet gave {code!r}: {message!r}"
    assert message == (
        "IPv6 networking is enabled but one or more specified subnets do not support IPv6. "
        "All subnets must support IPv6 when IPv6 networking is configured."
    ), f"IPv6 opt-in on an IPv4-only subnet said {message!r}"
    leaked = _apps_named(emrs, refused_name)
    for app_id in leaked:
        ctx.on_cleanup(lambda a=app_id: _drop_app(emrs, a))
    assert leaked == [], f"the refused request still created {len(leaked)} application(s)"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
