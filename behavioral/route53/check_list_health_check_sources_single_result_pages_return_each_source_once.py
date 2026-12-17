"""list-health-check-sources-single-result-pages-return-each-source-once."""
from __future__ import annotations

import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-health-check-sources-single-result-pages-return-each-source-once"
GROUP = "pagination"
SERVICES = ["route53"]

_CREATING = {"CREATE_PENDING", "CREATE_IN_PROGRESS"}
_GONE = "NoSuchHealthCheckSource"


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


def _wait_s(ctx, cap_s: float, reserve_s: float) -> float:
    """At most ``cap_s`` seconds, leaving ``reserve_s`` of the check's own budget unspent."""
    left = ctx.time_left()
    return cap_s if left is None else max(30.0, min(cap_s, left - reserve_s))


def _until(read, ok, what: str, budget_s: float):
    """Call ``read()`` until ``ok(value)``; reads first, backs off from 2 s, raises at the deadline."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() >= deadline:
            raise AssertionError(f"{what} did not happen within {budget_s:.0f}s; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)


def _status(r53, source_id: str) -> str:
    """The source's status, or the not-found code once it no longer exists."""
    try:
        return r53.get_health_check_source(HealthCheckSourceId=source_id)["HealthCheckSource"][
            "HealthCheckSourceStatus"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == _GONE:
            return _GONE
        raise


def _vpc_with_three_zones(ctx, ec2, cidr_prefix: str):
    """A tagged VPC, a security group and one subnet in each of three distinct zones."""
    label = [{"Key": "sim2real", "Value": CHECK}]
    zones = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]},
                     {"Name": "zone-type", "Values": ["availability-zone"]}]
        )["AvailabilityZones"]
    )
    assert len(zones) >= 3, f"three available zones are needed, the Region has {zones!r}"
    vpc_id = ec2.create_vpc(
        CidrBlock=f"{cidr_prefix}.0.0/16",
        TagSpecifications=[{"ResourceType": "vpc", "Tags": label + [
            {"Key": "Name", "Value": ctx.unique_name("sim2real-hcspage-")}]}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda v=vpc_id: ec2.delete_vpc(VpcId=v), "InvalidVpcID.NotFound"))
    subnets = []
    for n, zone in enumerate(zones[:3]):
        made = ec2.create_subnet(
            VpcId=vpc_id, CidrBlock=f"{cidr_prefix}.{n * 32}.0/20", AvailabilityZone=zone,
            TagSpecifications=[{"ResourceType": "subnet", "Tags": label}],
        )["Subnet"]
        ctx.on_cleanup(_teardown(lambda s=made["SubnetId"]: ec2.delete_subnet(SubnetId=s),
                                 "InvalidSubnetID.NotFound"))
        subnets.append((made["SubnetId"], made["AvailabilityZoneId"]))
    sg_id = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-hcspage-sg-"), Description="sim2real check source",
        VpcId=vpc_id, TagSpecifications=[{"ResourceType": "security-group", "Tags": label}],
    )["GroupId"]
    ctx.on_cleanup(_teardown(lambda g=sg_id: ec2.delete_security_group(GroupId=g),
                             "InvalidGroup.NotFound"))
    # the interfaces Route 53 places leave the VPC only after its source is deleted
    ctx.on_cleanup(lambda v=vpc_id: _until(
        lambda: ec2.describe_network_interfaces(
            Filters=[{"Name": "vpc-id", "Values": [v]}])["NetworkInterfaces"],
        lambda enis: not enis, "the VPC to hold no network interface", _wait_s(ctx, 300.0, 30.0)))
    return {
        "VpcId": vpc_id,
        "SubnetConfigurationList": [
            {"SubnetId": s, "AvailabilityZoneId": z, "SecurityGroupIdList": [sg_id]}
            for s, z in subnets
        ],
    }


def _create_source(ctx, r53, config) -> str:
    """Create a tagged health check source; its id, with the delete registered."""
    made = r53.create_health_check_source(
        CallerReference=str(uuid.uuid4()), HealthCheckSourceConfig=config,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    source_id = made["HealthCheckSourceId"]
    ctx.on_cleanup(_teardown(
        lambda s=source_id: r53.delete_health_check_source(HealthCheckSourceId=s), _GONE))
    return source_id


def _wait_created(ctx, r53, source_id: str) -> None:
    """Wait for the source's create to reach a terminal status and require CREATE_COMPLETED."""
    # placing interfaces in three zones takes minutes
    _budget_s = _wait_s(ctx, 900.0, 600.0)
    final = _until(lambda: _status(r53, source_id), lambda s: s not in _CREATING,
                   "the source's create to finish", _budget_s)
    assert final == "CREATE_COMPLETED", f"the source settled at {final!r}, not CREATE_COMPLETED"


def _retire(ctx, r53, source_id: str) -> None:
    """Delete one source once its create has settled and wait until reads no longer find it."""
    _budget_s = _wait_s(ctx, 900.0, 60.0)
    _until(lambda: _status(r53, source_id), lambda s: s not in _CREATING,
           "the source's create to finish", _budget_s)
    try:
        r53.delete_health_check_source(HealthCheckSourceId=source_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != _GONE:
            raise
    _until(lambda: _status(r53, source_id), lambda s: s == _GONE,
           "the source's delete to finish", _wait_s(ctx, 900.0, 60.0))


def _pages(r53, **extra) -> list[list[str]]:
    """Every page of ListHealthCheckSources as lists of ids, following NextToken to the end."""
    pages: list[list[str]] = []
    token = None
    while True:
        kwargs = dict(extra)
        if token:
            kwargs["NextToken"] = token
        resp = r53.list_health_check_sources(**kwargs)
        pages.append([s["HealthCheckSourceId"] for s in resp["HealthCheckSources"]])
        token = resp.get("NextToken")
        if not token:
            return pages
        assert len(pages) <= 200, f"paging had not ended after {len(pages)} pages"


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListHealthCheckSources read one source per page returns pages of at most one source whose
    concatenation holds each created source exactly once, the same sources as the one-page read.
    Reference: https://docs.aws.amazon.com/Route53/latest/APIReference/API_ListHealthCheckSources.html
    """
    ec2 = ctx.client("ec2")
    r53 = ctx.client("route53")
    first_net = _vpc_with_three_zones(ctx, ec2, "10.61")
    second_net = _vpc_with_three_zones(ctx, ec2, "10.62")

    ours: list[str] = []
    try:
        # one source at a time: each provisions interfaces in three zones
        for net in (first_net, second_net):
            ours.append(_create_source(ctx, r53, net))
            _wait_created(ctx, r53, ours[-1])
        assert ours[0] != ours[1], "both creates returned the same source id"

        single = _pages(r53, MaxResults="1")
        sizes = sorted({len(p) for p in single})
        assert all(len(p) <= 1 for p in single), f"MaxResults=1 returned pages of sizes {sizes!r}"
        joined = [sid for page in single for sid in page]
        repeats = sorted({sid for sid in joined if joined.count(sid) > 1})
        assert not repeats, f"{len(repeats)} source id(s) appeared on more than one page"
        for n, sid in enumerate(ours):
            assert joined.count(sid) == 1, (
                f"created source #{n + 1} appeared {joined.count(sid)} times across "
                f"{len(single)} single-result pages"
            )
        assert len(single) >= 2, f"two created sources fit on {len(single)} single-result page(s)"

        whole = _pages(r53)
        flat = [sid for page in whole for sid in page]
        assert sorted(set(joined)) == sorted(set(flat)), (
            f"single-result pages listed {len(set(joined))} sources, the default read "
            f"{len(set(flat))}; {len(set(joined) ^ set(flat))} differ"
        )
        for n, sid in enumerate(ours):
            assert sid in flat, f"the default read omitted created source #{n + 1}"
    finally:
        for sid in reversed(ours):
            _retire(ctx, r53, sid)

    _until(lambda: [sid for page in _pages(r53) for sid in page if sid in ours], lambda left: not left,
           "the deleted sources to leave the list", _wait_s(ctx, 120.0, 30.0))


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
