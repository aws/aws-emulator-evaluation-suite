"""health-check-source-list-entry-matches-its-get-output."""
from __future__ import annotations

import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "health-check-source-list-entry-matches-its-get-output"
GROUP = "health-check-sources"
SERVICES = ["route53"]

_CREATING = {"CREATE_PENDING", "CREATE_IN_PROGRESS"}
_FIELDS = ("HealthCheckSourceId", "HealthCheckSourceStatus", "StatusReasonCode", "StatusReason")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _cap(ctx, want_s: float, reserve_s: float) -> float:
    left = ctx.time_left()
    return want_s if left is None else max(20.0, min(want_s, left - reserve_s))


def _wait(probe, what: str, budget_s: float):
    """Call ``probe()`` until it returns something truthy; raise naming ``what`` when time runs out."""
    deadline = time.monotonic() + budget_s
    pause = 1.0
    last = None
    while True:
        ok, last = probe()
        if ok:
            return last
        if time.monotonic() >= deadline:
            raise AssertionError(f"waited {budget_s:.0f}s for {what}; last observed {last!r}")
        time.sleep(pause)
        pause = min(pause * 2, 20.0)


def _get(r53, source_id: str):
    """The source as GetHealthCheckSource returns it, or None once it is unknown."""
    try:
        return r53.get_health_check_source(HealthCheckSourceId=source_id)["HealthCheckSource"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchHealthCheckSource":
            return None
        raise


def _list_entry(r53, source_id: str):
    """The source's entry in ListHealthCheckSources, paging with MaxResults, or None."""
    args = {"MaxResults": "10"}
    for _ in range(40):
        page = r53.list_health_check_sources(**args)
        for src in page["HealthCheckSources"]:
            if src["HealthCheckSourceId"] == source_id:
                return src
        if not page.get("NextToken"):
            return None
        args["NextToken"] = page["NextToken"]
    raise AssertionError("ListHealthCheckSources did not end in 40 pages")


def _view(src) -> dict:
    """Every member of a source, its subnet list put in a stable order."""
    cfg = src["HealthCheckSourceConfig"]
    subnets = sorted(
        (c["SubnetId"], c["AvailabilityZoneId"], tuple(sorted(c["SecurityGroupIdList"])))
        for c in cfg["SubnetConfigurationList"]
    )
    out = {k: src.get(k) for k in _FIELDS}
    out["VpcId"] = cfg["VpcId"]
    out["Subnets"] = subnets
    return out


def _private_network(ctx, ec2):
    """A tagged VPC, one security group, and one subnet in each of three distinct zones."""
    tagging = [{"Key": "sim2real", "Value": CHECK}]
    zones = sorted(
        (z["ZoneId"], z["ZoneName"]) for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]},
                     {"Name": "zone-type", "Values": ["availability-zone"]}])["AvailabilityZones"]
    )
    assert len(zones) >= 3, f"three available zones are needed, the Region has {zones!r}"
    vpc_id = ec2.create_vpc(
        CidrBlock="10.77.0.0/16",
        TagSpecifications=[{"ResourceType": "vpc", "Tags": tagging}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda v=vpc_id: ec2.delete_vpc(VpcId=v), "InvalidVpcID.NotFound"))
    placed = []
    for n, (zone_id, zone_name) in enumerate(zones[:3]):
        subnet = ec2.create_subnet(
            VpcId=vpc_id, CidrBlock=f"10.77.{n * 8}.0/21", AvailabilityZone=zone_name,
            TagSpecifications=[{"ResourceType": "subnet", "Tags": tagging}],
        )["Subnet"]
        ctx.on_cleanup(_teardown(lambda s=subnet["SubnetId"]: ec2.delete_subnet(SubnetId=s),
                                 "InvalidSubnetID.NotFound"))
        assert subnet["AvailabilityZoneId"] == zone_id, f"subnet placed in {subnet['AvailabilityZoneId']!r}"
        placed.append((subnet["SubnetId"], zone_id))
    sg_id = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-hcsrc-"), Description="sim2real private health checks",
        VpcId=vpc_id, TagSpecifications=[{"ResourceType": "security-group", "Tags": tagging}],
    )["GroupId"]
    ctx.on_cleanup(_teardown(lambda g=sg_id: ec2.delete_security_group(GroupId=g),
                             "InvalidGroup.NotFound"))
    return vpc_id, placed, sg_id


def _interfaces(ec2, vpc_id: str) -> list:
    return ec2.describe_network_interfaces(
        Filters=[{"Name": "vpc-id", "Values": [vpc_id]}])["NetworkInterfaces"]


def _remove_source(ctx, r53, ec2, source_id: str, vpc_id: str) -> None:
    """Wait out a create in flight, delete the source, then wait until it and its interfaces are gone."""
    _wait(lambda: (lambda s: (s is None or s["HealthCheckSourceStatus"] not in _CREATING, s))(
        _get(r53, source_id)), "the source's create to settle", _cap(ctx, 900.0, 300.0))
    try:
        r53.delete_health_check_source(HealthCheckSourceId=source_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchHealthCheckSource":
            raise
    _wait(lambda: (lambda s: (s is None, s and s["HealthCheckSourceStatus"]))(_get(r53, source_id)),
          "the source to be deleted", _cap(ctx, 600.0, 120.0))
    _wait(lambda: (lambda e: (not e, len(e)))(_interfaces(ec2, vpc_id)),
          "the source's network interfaces to leave the VPC", _cap(ctx, 300.0, 60.0))


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Once a health check source is CREATE_COMPLETED, its ListHealthCheckSources entry equals its
    GetHealthCheckSource output member for member: id, status, reason fields and the whole config.

    Reference: https://docs.aws.amazon.com/Route53/latest/APIReference/API_ListHealthCheckSources.html
    """
    ec2 = ctx.client("ec2")
    r53 = ctx.client("route53")
    vpc_id, placed, sg_id = _private_network(ctx, ec2)

    created = r53.create_health_check_source(
        CallerReference=str(uuid.uuid4()),
        HealthCheckSourceConfig={
            "VpcId": vpc_id,
            "SubnetConfigurationList": [
                {"SubnetId": s, "AvailabilityZoneId": z, "SecurityGroupIdList": [sg_id]}
                for s, z in placed
            ],
        },
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    source_id = created["HealthCheckSourceId"]
    try:
        assert isinstance(source_id, str) and 1 <= len(source_id) <= 64 and "/" not in source_id, (
            f"CreateHealthCheckSource returned id {source_id!r}"
        )
        # creating a source places an interface in each subnet and takes minutes
        left = ctx.time_left()
        _budget_s = 900.0 if left is None else max(30.0, min(900.0, left - 420.0))
        ready = _wait(
            lambda: (lambda s: (s is not None and s["HealthCheckSourceStatus"] not in _CREATING, s))(
                _get(r53, source_id)),
            "a terminal create status", _budget_s)
        assert ready["HealthCheckSourceStatus"] == "CREATE_COMPLETED", (
            f"the source settled at {ready['HealthCheckSourceStatus']!r} ({ready.get('StatusReasonCode')!r})"
        )
        want = {
            "HealthCheckSourceId": source_id, "HealthCheckSourceStatus": "CREATE_COMPLETED",
            "StatusReasonCode": None, "StatusReason": None, "VpcId": vpc_id,
            "Subnets": sorted((s, z, (sg_id,)) for s, z in placed),
        }
        assert _view(ready) == want, f"GetHealthCheckSource shows {_view(ready)!r}, created {want!r}"

        def _agree():
            entry = _list_entry(r53, source_id)
            got = _get(r53, source_id)
            pair = (entry and _view(entry), got and _view(got))
            return pair[0] is not None and pair[0] == pair[1], pair

        listed, read = _wait(_agree, "the list entry to match the read", _cap(ctx, 120.0, 400.0))
        assert listed == read == want, f"list entry {listed!r} and read {read!r} differ from {want!r}"
    finally:
        _remove_source(ctx, r53, ec2, source_id, vpc_id)

    assert _get(r53, source_id) is None, "the deleted source is still readable"
    gone = _wait(lambda: (lambda e: (e is None, e))(_list_entry(r53, source_id)),
                 "the deleted source to leave the list", _cap(ctx, 120.0, 30.0))
    assert gone is None, f"the deleted source is still listed: {gone!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
