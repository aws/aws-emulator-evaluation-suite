"""health-check-source-reused-caller-reference-with-other-settings-rejected."""
from __future__ import annotations

import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "health-check-source-reused-caller-reference-with-other-settings-rejected"
GROUP = "health-check-sources"
SERVICES = ["route53"]

_SOURCE_GONE = "NoSuchHealthCheckSource"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _budget(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    return cap_s if left is None else max(30.0, min(cap_s, left - 120.0))


def _poll(read, done, what: str, budget_s: float):
    """``read()`` until ``done(value)``, backing off from 2 s; raises with the last value."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget_s:.0f}s; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)


def _network(ctx, ec2):
    """A tagged VPC with two security groups and a subnet in each of three distinct zones."""
    tag = [{"Key": "sim2real", "Value": CHECK}]
    zones = sorted(
        (z["ZoneId"], z["ZoneName"])
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]},
                     {"Name": "zone-type", "Values": ["availability-zone"]}]
        )["AvailabilityZones"]
    )
    assert len(zones) >= 3, f"the Region offers {len(zones)} available zones, three are needed"
    vpc = ec2.create_vpc(
        CidrBlock="10.41.0.0/16",
        TagSpecifications=[{"ResourceType": "vpc", "Tags": tag + [
            {"Key": "Name", "Value": ctx.unique_name("sim2real-hcsref-vpc-")}]}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda v=vpc: ec2.delete_vpc(VpcId=v), "InvalidVpcID.NotFound"))
    subnets = []
    for i, (zone_id, zone_name) in enumerate(zones[:3]):
        sub = ec2.create_subnet(
            VpcId=vpc, CidrBlock=f"10.41.{16 * i}.0/20", AvailabilityZone=zone_name,
            TagSpecifications=[{"ResourceType": "subnet", "Tags": tag}],
        )["Subnet"]
        ctx.on_cleanup(_teardown(lambda s=sub["SubnetId"]: ec2.delete_subnet(SubnetId=s),
                                 "InvalidSubnetID.NotFound"))
        subnets.append((sub["SubnetId"], sub["AvailabilityZoneId"]))
    groups = []
    for _ in range(2):
        group = ec2.create_security_group(
            GroupName=ctx.unique_name("sim2real-hcsref-sg-"),
            Description="sim2real caller reference reuse",
            VpcId=vpc, TagSpecifications=[{"ResourceType": "security-group", "Tags": tag}],
        )["GroupId"]
        ctx.on_cleanup(_teardown(lambda g=group: ec2.delete_security_group(GroupId=g),
                                 "InvalidGroup.NotFound"))
        groups.append(group)
    # Route 53's interfaces leave the VPC only after the source is gone; wait before the group.
    ctx.on_cleanup(lambda v=vpc: _poll(
        lambda: ec2.describe_network_interfaces(
            Filters=[{"Name": "vpc-id", "Values": [v]}])["NetworkInterfaces"],
        lambda enis: not enis, "no network interfaces left in the VPC", _budget(ctx, 300.0)))
    return vpc, subnets, groups


def _read(r53, source_id: str):
    """(None, status) while the source is readable, else the refusal's (code, message)."""
    try:
        src = r53.get_health_check_source(HealthCheckSourceId=source_id)["HealthCheckSource"]
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    return None, src["HealthCheckSourceStatus"]


def _delete_source(r53, source_id: str, budget_s: float) -> None:
    """Delete the source and wait until reads no longer find it."""
    try:
        r53.delete_health_check_source(HealthCheckSourceId=source_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != _SOURCE_GONE:
            raise
    _poll(lambda: _read(r53, source_id), lambda cm: cm[0] == _SOURCE_GONE,
          "health check source deleted", budget_s)


def _retire(ctx, r53, ec2, source_id: str, vpc: str) -> None:
    """Let a create in flight settle, delete the source, then wait out it and its interfaces."""
    left = ctx.time_left()
    # a source cannot be deleted while it is still being created, which takes minutes
    _budget_s = 900.0 if left is None else max(30.0, min(900.0, left - 60.0))
    _poll(lambda: _read(r53, source_id),
          lambda cm: cm[1] not in {"CREATE_PENDING", "CREATE_IN_PROGRESS"},
          "a terminal create status", _budget_s)
    _delete_source(r53, source_id, _budget(ctx, 600.0))
    _poll(lambda: ec2.describe_network_interfaces(
        Filters=[{"Name": "vpc-id", "Values": [vpc]}])["NetworkInterfaces"],
        lambda found: not found, "the source's interfaces to leave the VPC", _budget(ctx, 300.0))


def _assert_source_id(value, where: str) -> None:
    """A HealthCheckSourceId is a 1 to 64 character string usable as one URI path label."""
    assert isinstance(value, str) and 1 <= len(value) <= 64 and not any(
        ch == "/" or ch.isspace() for ch in value
    ), f"{where} returned id {value!r}, expected 1-64 characters with no '/' or whitespace"


def _listed(r53) -> dict:
    """Every health check source the account lists, by id, following NextToken."""
    found, token = {}, None
    while True:
        page = r53.list_health_check_sources(**({"NextToken": token} if token else {}))
        for src in page["HealthCheckSources"]:
            found[src["HealthCheckSourceId"]] = src
        token = page.get("NextToken")
        if not token:
            return found


def _config(vpc, subnets, groups):
    return {
        "VpcId": vpc,
        "SubnetConfigurationList": [
            {"SubnetId": s, "AvailabilityZoneId": z, "SecurityGroupIdList": list(groups)}
            for s, z in subnets
        ],
    }


def _sources_in(r53, vpc: str) -> list:
    return sorted(sid for sid, src in _listed(r53).items()
                  if src["HealthCheckSourceConfig"]["VpcId"] == vpc)


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Repeating CreateHealthCheckSource with the same CallerReference and settings returns the
    same source, while the same CallerReference with other security groups is refused with
    HealthCheckSourceAlreadyExists and creates nothing.
    """
    ec2 = ctx.client("ec2")
    r53 = ctx.client("route53")
    vpc, subnets, groups = _network(ctx, ec2)
    reference = str(uuid.uuid4())
    first_config = _config(vpc, subnets, groups[:1])

    first = r53.create_health_check_source(
        CallerReference=reference, HealthCheckSourceConfig=first_config,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    source_id = first["HealthCheckSourceId"]
    ctx.on_cleanup(lambda s=source_id: _delete_source(r53, s, _budget(ctx, 600.0)))
    try:
        _assert_source_id(source_id, "the first CreateHealthCheckSource")
        again = r53.create_health_check_source(
            CallerReference=reference, HealthCheckSourceConfig=first_config,
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        )
        if again["HealthCheckSourceId"] != source_id:
            ctx.on_cleanup(lambda s=again["HealthCheckSourceId"]: _delete_source(
                r53, s, _budget(ctx, 600.0)))
        _assert_source_id(again["HealthCheckSourceId"], "the repeated CreateHealthCheckSource")
        assert again["HealthCheckSourceId"] == source_id, (
            "repeating the create with the same reference and settings made a second source"
        )

        try:
            other = r53.create_health_check_source(
                CallerReference=reference, HealthCheckSourceConfig=_config(vpc, subnets, groups),
                Tags=[{"Key": "sim2real", "Value": CHECK}],
            )
        except ClientError as exc:
            code, message = exc.response["Error"]["Code"], exc.response["Error"].get("Message")
        else:
            if other["HealthCheckSourceId"] != source_id:
                ctx.on_cleanup(lambda s=other["HealthCheckSourceId"]: _delete_source(
                    r53, s, _budget(ctx, 600.0)))
            raise AssertionError(f"reusing the reference with other groups was accepted: {other!r}")
        masked = str(message).replace(reference, "<reference>")
        assert (code, masked) == (
            "HealthCheckSourceAlreadyExists",
            "A health check source with the same caller reference <reference> has already been created",
        ), f"the reuse answered {code!r}: {message!r}"

        left = ctx.time_left()
        # creating a source places interfaces in three zones and takes minutes
        _budget_s = 900.0 if left is None else max(30.0, min(900.0, left - 240.0))
        ready = _poll(
            lambda: r53.get_health_check_source(HealthCheckSourceId=source_id)["HealthCheckSource"],
            lambda s: s["HealthCheckSourceStatus"] not in {"CREATE_PENDING", "CREATE_IN_PROGRESS"},
            "a terminal create status", _budget_s,
        )
        assert ready["HealthCheckSourceStatus"] == "CREATE_COMPLETED", (
            f"source settled at {ready['HealthCheckSourceStatus']!r}: {ready.get('StatusReasonCode')!r}"
        )
        kept = sorted(tuple(c["SecurityGroupIdList"])
                      for c in ready["HealthCheckSourceConfig"]["SubnetConfigurationList"])
        assert kept == [(groups[0],)] * len(subnets), f"the source now uses groups {kept!r}"
        mine = _sources_in(r53, vpc)
        assert mine == [source_id], f"the VPC holds {len(mine)} sources, expected exactly the first"
    finally:
        _retire(ctx, r53, ec2, source_id, vpc)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
