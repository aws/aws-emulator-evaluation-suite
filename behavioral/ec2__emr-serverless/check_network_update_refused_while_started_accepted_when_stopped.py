"""network-update-refused-while-started-accepted-when-stopped."""
from __future__ import annotations

import ipaddress
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "network-update-refused-while-started-accepted-when-stopped"
GROUP = "application-network"
SERVICES = ["ec2", "emr-serverless"]

RELEASE = "emr-7.14.0"
IPV6_FLAG = "spark.emr-serverless.networking.ipv6.enabled"
STARTED_MESSAGE = (
    "Only the following configurations can be updated when an application is in STARTED state: "
    "schedulerConfiguration.maxConcurrentRuns, extendedSupportConfiguration, imageConfiguration, "
    "workerTypeSpecifications.imageConfiguration, maximumCapacity."
)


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


def _budget(ctx, want):
    left = ctx.time_left()
    return want if left is None else max(5.0, min(want, left - 120))


def _usable_zone(ec2):
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"])
    assert zones, "the Region reported no available Availability Zone"
    return zones[0]


def _delete_subnet(ec2, subnet_id):
    """Wait for interfaces the application placed in the subnet to go, then delete it."""
    _until(lambda: ec2.describe_network_interfaces(
        Filters=[{"Name": "subnet-id", "Values": [subnet_id]}])["NetworkInterfaces"],
        lambda enis: not enis, f"network interfaces leaving {subnet_id}", 600)
    _swallow(lambda: ec2.delete_subnet(SubnetId=subnet_id), "InvalidSubnetID.NotFound")()


def _app_state(emrs, app_id):
    try:
        return emrs.get_application(applicationId=app_id)["application"]["state"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return "TERMINATED"
        raise


def _delete_app(emrs, app_id):
    """Stop a started application, delete it and wait until it is gone."""
    state = _until(lambda: _app_state(emrs, app_id),
                   lambda s: s not in ("CREATING", "STARTING", "STOPPING"), "a settled state", 600)
    if state == "TERMINATED":
        return
    if state == "STARTED":
        emrs.stop_application(applicationId=app_id)
        _until(lambda: _app_state(emrs, app_id), lambda s: s == "STOPPED", "stop", 600)
    _swallow(lambda: emrs.delete_application(applicationId=app_id), "ResourceNotFoundException")()
    _until(lambda: _app_state(emrs, app_id), lambda s: s == "TERMINATED", "deletion", 600)


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:negative-classes",
      "concern:representation", "plane:control")
def run(ctx) -> None:
    """A Spark application takes new subnets and the IPv6 opt-in while CREATED and STOPPED, and
    refuses the same network change while STARTED, keeping the network and opt-in it started with.

    Reference: https://docs.aws.amazon.com/emr/latest/EMR-Serverless-UserGuide/ipv6-subnets.html
    """
    ec2 = ctx.client("ec2")
    emrs = ctx.client("emr-serverless")
    name = ctx.unique_name("sim2real-xsvc-emrs-net-")

    vpc_id = ec2.create_vpc(CidrBlock="10.71.0.0/16", AmazonProvidedIpv6CidrBlock=True,
                            TagSpecifications=_tagspec("vpc", name))["Vpc"]["VpcId"]
    ctx.on_cleanup(_swallow(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    v6 = _until(lambda: [a for a in ec2.describe_vpcs(VpcIds=[vpc_id])["Vpcs"][0].get(
        "Ipv6CidrBlockAssociationSet", []) if a["Ipv6CidrBlockState"]["State"] == "associated"],
        bool, "the VPC's IPv6 block association", 120)
    v6_subnets = ipaddress.ip_network(v6[0]["Ipv6CidrBlock"]).subnets(new_prefix=64)
    zone = _usable_zone(ec2)

    sg_id = ec2.create_security_group(GroupName=name, Description="sim2real emr serverless",
                                      VpcId=vpc_id,
                                      TagSpecifications=_tagspec("security-group", name))["GroupId"]
    ctx.on_cleanup(_swallow(lambda: ec2.delete_security_group(GroupId=sg_id),
                            "InvalidGroup.NotFound"))
    v4_only = ec2.create_subnet(VpcId=vpc_id, CidrBlock="10.71.1.0/24", AvailabilityZone=zone,
                                TagSpecifications=_tagspec("subnet", name))["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: _delete_subnet(ec2, v4_only))
    dual = ec2.create_subnet(VpcId=vpc_id, CidrBlock="10.71.2.0/24", AvailabilityZone=zone,
                             Ipv6CidrBlock=str(next(v6_subnets)),
                             TagSpecifications=_tagspec("subnet", name))["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: _delete_subnet(ec2, dual))
    ec2.modify_subnet_attribute(SubnetId=dual, AssignIpv6AddressOnCreation={"Value": True})

    app_id = emrs.create_application(
        name=name, releaseLabel=RELEASE, type="SPARK", clientToken=str(uuid.uuid4()),
        networkConfiguration={"subnetIds": [v4_only], "securityGroupIds": [sg_id]},
        autoStopConfiguration={"enabled": True, "idleTimeoutMinutes": 15},
        tags={"sim2real": CHECK})["applicationId"]
    ctx.on_cleanup(lambda: _delete_app(emrs, app_id))
    _until(lambda: _app_state(emrs, app_id), lambda s: s == "CREATED", "CREATED", _budget(ctx, 300))

    to_dual = {"subnetIds": [dual], "securityGroupIds": [sg_id]}
    opt_in = [{"classification": "spark-defaults", "properties": {IPV6_FLAG: "true"}}]
    emrs.update_application(applicationId=app_id, clientToken=str(uuid.uuid4()),
                            networkConfiguration=to_dual, runtimeConfiguration=opt_in)
    created_view = emrs.get_application(applicationId=app_id)["application"]
    assert created_view["state"] == "CREATED", f"state after the update: {created_view['state']!r}"
    assert created_view["networkConfiguration"]["subnetIds"] == [dual], (
        f"CREATED update left subnets {created_view['networkConfiguration']['subnetIds']!r}")
    props = {c["classification"]: c.get("properties", {})
             for c in created_view.get("runtimeConfiguration", [])}
    assert props.get("spark-defaults", {}).get(IPV6_FLAG) == "true", (
        f"runtimeConfiguration after the CREATED update: {created_view.get('runtimeConfiguration')!r}")

    emrs.start_application(applicationId=app_id)
    _until(lambda: _app_state(emrs, app_id), lambda s: s == "STARTED", "STARTED", _budget(ctx, 600))

    back = {"subnetIds": [v4_only], "securityGroupIds": [sg_id]}
    opt_out = [{"classification": "spark-defaults", "properties": {IPV6_FLAG: "false"}}]
    code, message = _refusal(lambda: emrs.update_application(
        applicationId=app_id, clientToken=str(uuid.uuid4()),
        networkConfiguration=back, runtimeConfiguration=opt_out))
    assert code == "ValidationException", f"network update while STARTED gave {code!r}: {message!r}"
    assert message == STARTED_MESSAGE, f"network update while STARTED said {message!r}"
    started_view = emrs.get_application(applicationId=app_id)["application"]
    assert started_view["networkConfiguration"]["subnetIds"] == [dual], (
        f"refused update still moved subnets to {started_view['networkConfiguration']['subnetIds']!r}")
    assert started_view["networkConfiguration"]["securityGroupIds"] == [sg_id], (
        f"security groups after the refused update: {started_view['networkConfiguration']!r}")
    started_props = {c["classification"]: c.get("properties", {})
                     for c in started_view.get("runtimeConfiguration", [])}
    assert started_props.get("spark-defaults", {}).get(IPV6_FLAG) == "true", (
        f"runtimeConfiguration after the refused update: {started_view.get('runtimeConfiguration')!r}")

    emrs.stop_application(applicationId=app_id)
    _until(lambda: _app_state(emrs, app_id), lambda s: s == "STOPPED", "STOPPED", _budget(ctx, 600))
    emrs.update_application(applicationId=app_id, clientToken=str(uuid.uuid4()),
                            networkConfiguration=back, runtimeConfiguration=opt_out)
    final = emrs.get_application(applicationId=app_id)["application"]
    assert final["state"] == "STOPPED", f"state after the STOPPED update: {final['state']!r}"
    assert final["networkConfiguration"]["subnetIds"] == [v4_only], (
        f"STOPPED update left subnets {final['networkConfiguration']['subnetIds']!r}")
    assert final["networkConfiguration"]["securityGroupIds"] == [sg_id], (
        f"security groups after the STOPPED update: {final['networkConfiguration']!r}")
    final_props = {c["classification"]: c.get("properties", {})
                   for c in final.get("runtimeConfiguration", [])}
    assert final_props.get("spark-defaults", {}).get(IPV6_FLAG) == "false", (
        f"runtimeConfiguration after the STOPPED update: {final.get('runtimeConfiguration')!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
