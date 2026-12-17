"""health-check-source-create-read-list-delete-round-trip."""
from __future__ import annotations

import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "health-check-source-create-read-list-delete-round-trip"
GROUP = "health-check-sources"
SERVICES = ["route53"]

_SOURCE_GONE = "NoSuchHealthCheckSource"
_GONE_TEMPLATE = "A health check source with id <id> does not exist."


def _masked(message, run_value: str) -> str:
    """The refusal message with this run's own identifier replaced by ``<id>``."""
    return str(message).replace(run_value, "<id>")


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


def _error(fn):
    """(code, message) of the ClientError ``fn()`` raises; an unexpected success fails."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message")
    raise AssertionError(f"expected the call to be refused, but it answered {result!r}")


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
    """A tagged VPC with one security group and a subnet in each of three distinct zones."""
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
        CidrBlock="10.40.0.0/16",
        TagSpecifications=[{"ResourceType": "vpc", "Tags": tag + [
            {"Key": "Name", "Value": ctx.unique_name("sim2real-hcs-vpc-")}]}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda v=vpc: ec2.delete_vpc(VpcId=v), "InvalidVpcID.NotFound"))
    subnets = []
    for i, (zone_id, zone_name) in enumerate(zones[:3]):
        sub = ec2.create_subnet(
            VpcId=vpc, CidrBlock=f"10.40.{16 * i}.0/20", AvailabilityZone=zone_name,
            TagSpecifications=[{"ResourceType": "subnet", "Tags": tag}],
        )["Subnet"]
        ctx.on_cleanup(_teardown(lambda s=sub["SubnetId"]: ec2.delete_subnet(SubnetId=s),
                                 "InvalidSubnetID.NotFound"))
        subnets.append((sub["SubnetId"], sub["AvailabilityZoneId"]))
    group = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-hcs-sg-"), Description="sim2real health check source",
        VpcId=vpc, TagSpecifications=[{"ResourceType": "security-group", "Tags": tag}],
    )["GroupId"]
    ctx.on_cleanup(_teardown(lambda g=group: ec2.delete_security_group(GroupId=g),
                             "InvalidGroup.NotFound"))
    # Route 53's interfaces leave the VPC only after the source is gone; wait before the group.
    ctx.on_cleanup(lambda v=vpc: _poll(
        lambda: ec2.describe_network_interfaces(
            Filters=[{"Name": "vpc-id", "Values": [v]}])["NetworkInterfaces"],
        lambda enis: not enis, "no network interfaces left in the VPC", _budget(ctx, 300.0)))
    return vpc, subnets, group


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


@tags("axis:happy-path", "cap:c2", "concern:representation", "concern:negative-classes",
      "plane:control")
def run(ctx) -> None:
    """A health check source reaches CREATE_COMPLETED echoing its VPC, subnets, zones and groups,
    is listed and tagged, and lists no health checks while none uses it; after delete it is
    unreadable, unlisted and a second delete is refused.
    Reference: https://docs.aws.amazon.com/Route53/latest/APIReference/API_HealthCheckSource.html
    """
    ec2 = ctx.client("ec2")
    r53 = ctx.client("route53")
    vpc, subnets, group = _network(ctx, ec2)
    config = {
        "VpcId": vpc,
        "SubnetConfigurationList": [
            {"SubnetId": s, "AvailabilityZoneId": z, "SecurityGroupIdList": [group]}
            for s, z in subnets
        ],
    }

    created = r53.create_health_check_source(
        CallerReference=str(uuid.uuid4()), HealthCheckSourceConfig=config,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    source_id = created["HealthCheckSourceId"]
    ctx.on_cleanup(lambda s=source_id: _delete_source(r53, s, _budget(ctx, 600.0)))
    try:
        _assert_source_id(source_id, "CreateHealthCheckSource")
        assert created["HealthCheckSourceStatus"] in {
            "CREATE_PENDING", "CREATE_IN_PROGRESS", "CREATE_COMPLETED"
        }, f"create answered status {created['HealthCheckSourceStatus']!r}"
        location = created["Location"]
        assert location.endswith(f"/2013-04-01/healthchecksource/{source_id}"), (
            f"Location {location!r} does not name the new source"
        )

        left = ctx.time_left()
        # creating a source places interfaces in three zones and takes minutes
        _budget_s = 900.0 if left is None else max(30.0, min(900.0, left - 240.0))
        ready = _poll(
            lambda: r53.get_health_check_source(HealthCheckSourceId=source_id)["HealthCheckSource"],
            lambda s: s["HealthCheckSourceStatus"] not in {"CREATE_PENDING", "CREATE_IN_PROGRESS"},
            "a terminal create status", _budget_s,
        )
        assert ready["HealthCheckSourceStatus"] == "CREATE_COMPLETED", (
            f"source settled at {ready['HealthCheckSourceStatus']!r}: "
            f"{ready.get('StatusReasonCode')!r}"
        )
        assert ready["HealthCheckSourceId"] == source_id, f"read returned {ready['HealthCheckSourceId']!r}"
        assert "StatusReasonCode" not in ready, f"a completed source carries {ready['StatusReasonCode']!r}"
        echoed = ready["HealthCheckSourceConfig"]
        assert echoed["VpcId"] == vpc, f"read echoes VPC {echoed['VpcId']!r}"
        got = sorted((c["SubnetId"], c["AvailabilityZoneId"], tuple(c["SecurityGroupIdList"]))
                     for c in echoed["SubnetConfigurationList"])
        want = sorted((s, z, (group,)) for s, z in subnets)
        assert got == want, f"read echoes subnets {got!r}, created {want!r}"

        listed = _listed(r53)
        assert source_id in listed, f"ListHealthCheckSources omits the new source among {len(listed)}"
        assert listed[source_id]["HealthCheckSourceStatus"] == "CREATE_COMPLETED", (
            f"list reports {listed[source_id]['HealthCheckSourceStatus']!r}"
        )
        assert listed[source_id]["HealthCheckSourceConfig"]["VpcId"] == vpc, "list entry names another VPC"

        tag_set = r53.list_tags_for_resource(ResourceType="healthchecksource", ResourceId=source_id)
        tags_seen = {t["Key"]: t["Value"] for t in tag_set["ResourceTagSet"]["Tags"]}
        assert tags_seen == {"sim2real": CHECK}, f"source carries tags {tags_seen!r}"

        checks = r53.list_health_checks_by_source(HealthCheckSourceId=source_id)
        assert checks["HealthChecks"] == [], f"a new source lists health checks {checks['HealthChecks']!r}"
        assert checks["IsTruncated"] is False, f"IsTruncated is {checks['IsTruncated']!r}"

        deleted = r53.delete_health_check_source(HealthCheckSourceId=source_id)
        assert deleted["HealthCheckSourceId"] == source_id, (
            f"delete echoes {deleted['HealthCheckSourceId']!r}"
        )
        assert deleted["HealthCheckSourceStatus"] in {
            "DELETE_PENDING", "DELETE_IN_PROGRESS", "DELETE_COMPLETED"
        }, f"delete answered status {deleted['HealthCheckSourceStatus']!r}"

        code, message = _poll(lambda: _read(r53, source_id), lambda cm: cm[0] is not None,
                              "the source to be unreadable", _budget(ctx, 600.0))
        assert (code, _masked(message, source_id)) == (_SOURCE_GONE, _GONE_TEMPLATE), (
            f"read of the deleted source answered {code!r}: {message!r}"
        )
        _poll(lambda: _listed(r53), lambda found: source_id not in found,
              "the source to leave the list", _budget(ctx, 120.0))

        code, message = _error(lambda: r53.delete_health_check_source(HealthCheckSourceId=source_id))
        assert (code, _masked(message, source_id)) == (_SOURCE_GONE, _GONE_TEMPLATE), (
            f"a second delete answered {code!r}: {message!r}"
        )
    finally:
        _retire(ctx, r53, ec2, source_id, vpc)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
