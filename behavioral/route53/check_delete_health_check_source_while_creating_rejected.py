"""delete-health-check-source-while-creating-rejected."""
from __future__ import annotations

import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-health-check-source-while-creating-rejected"
GROUP = "health-check-sources"
SERVICES = ["route53"]

_PENDING = {"CREATE_PENDING", "CREATE_IN_PROGRESS"}
_MISSING = "NoSuchHealthCheckSource"
_REFUSED = "PriorRequestNotComplete"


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


def _refusal(call):
    """(code, message) of the error ``call()`` raises; a call that succeeds fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but answered {answer!r}")


def _limit(ctx, cap_s: float, keep_s: float) -> float:
    """``cap_s``, cut so that ``keep_s`` of the check's remaining time stays unspent."""
    left = ctx.time_left()
    return cap_s if left is None else max(30.0, min(cap_s, left - keep_s))


def _wait_for(read, done, what: str, budget_s: float):
    """Read until ``done(value)``; first read at once, then back off from 2 s; raise on timeout."""
    deadline = time.monotonic() + budget_s
    nap = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() >= deadline:
            raise AssertionError(f"{what}: not seen within {budget_s:.0f}s, last read {value!r}")
        time.sleep(nap)
        nap = min(nap * 1.5, 15.0)


def _state(r53, source_id: str) -> str:
    try:
        got = r53.get_health_check_source(HealthCheckSourceId=source_id)["HealthCheckSource"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == _MISSING:
            return _MISSING
        raise
    return got["HealthCheckSourceStatus"]


def _network(ctx, ec2) -> dict:
    """A HealthCheckSourceConfig over a new tagged VPC: three zones, one subnet and group each."""
    tagset = [{"Key": "sim2real", "Value": CHECK}]
    names = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]},
                     {"Name": "zone-type", "Values": ["availability-zone"]}]
        )["AvailabilityZones"]
    )
    assert len(names) >= 3, f"the Region offers zones {names!r}; a source needs three"
    vpc = ec2.create_vpc(
        CidrBlock="10.63.0.0/16",
        TagSpecifications=[{"ResourceType": "vpc", "Tags": tagset + [
            {"Key": "Name", "Value": ctx.unique_name("sim2real-hcsdel-")}]}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda v=vpc: ec2.delete_vpc(VpcId=v), "InvalidVpcID.NotFound"))
    group = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-hcsdel-sg-"), Description="sim2real check source",
        VpcId=vpc, TagSpecifications=[{"ResourceType": "security-group", "Tags": tagset}],
    )["GroupId"]
    ctx.on_cleanup(_teardown(lambda g=group: ec2.delete_security_group(GroupId=g),
                             "InvalidGroup.NotFound"))
    entries = []
    for i, zone in enumerate(names[:3]):
        sub = ec2.create_subnet(
            VpcId=vpc, CidrBlock=f"10.63.{64 + 16 * i}.0/20", AvailabilityZone=zone,
            TagSpecifications=[{"ResourceType": "subnet", "Tags": tagset}],
        )["Subnet"]
        ctx.on_cleanup(_teardown(lambda s=sub["SubnetId"]: ec2.delete_subnet(SubnetId=s),
                                 "InvalidSubnetID.NotFound"))
        entries.append({"SubnetId": sub["SubnetId"], "AvailabilityZoneId": sub["AvailabilityZoneId"],
                        "SecurityGroupIdList": [group]})
    # subnets and the group free up only once Route 53 has removed its interfaces
    ctx.on_cleanup(lambda v=vpc: _wait_for(
        lambda: ec2.describe_network_interfaces(
            Filters=[{"Name": "vpc-id", "Values": [v]}])["NetworkInterfaces"],
        lambda found: not found, "an empty VPC", _limit(ctx, 300.0, 30.0)))
    return {"VpcId": vpc, "SubnetConfigurationList": entries}


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DeleteHealthCheckSource on a source still being created is refused with
    PriorRequestNotComplete and the source still completes; then the identical delete removes it.
    Reference: https://docs.aws.amazon.com/Route53/latest/APIReference/API_DeleteHealthCheckSource.html
    """
    ec2 = ctx.client("ec2")
    r53 = ctx.client("route53")
    config = _network(ctx, ec2)

    made = r53.create_health_check_source(
        CallerReference=str(uuid.uuid4()), HealthCheckSourceConfig=config,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    source_id = made["HealthCheckSourceId"]
    ctx.on_cleanup(_teardown(
        lambda s=source_id: r53.delete_health_check_source(HealthCheckSourceId=s), _MISSING))
    deleted = False
    try:
        # deleted at once, while the create is still under way; the message names that status
        code, message = _refusal(lambda: r53.delete_health_check_source(HealthCheckSourceId=source_id))
        seen = str(message).rsplit(" ", 1)[-1].rstrip(".")
        assert seen in _PENDING, f"the refusal names status {seen!r}, not a create in progress"
        assert (code, message) == (
            _REFUSED,
            f"DeleteHealthCheckSource is not allowed for health check source {source_id}"
            f" in status {seen}.",
        ), f"deleting a source still being created answered {code!r}: {message!r}"

        # creating places interfaces in three zones, which takes minutes
        _budget_s = _limit(ctx, 900.0, 420.0)
        final = _wait_for(lambda: _state(r53, source_id), lambda s: s not in _PENDING,
                          "the create to finish", _budget_s)
        assert final == "CREATE_COMPLETED", (
            f"the refused delete left the source to settle at {final!r}, not CREATE_COMPLETED"
        )

        answer = r53.delete_health_check_source(HealthCheckSourceId=source_id)
        assert answer["HealthCheckSourceId"] == source_id, "the delete echoed another source id"
        assert answer["HealthCheckSourceStatus"] in {
            "DELETE_PENDING", "DELETE_IN_PROGRESS", "DELETE_COMPLETED"
        }, f"the delete of a completed source answered {answer['HealthCheckSourceStatus']!r}"
        deleted = True
        gone = _wait_for(lambda: _state(r53, source_id), lambda s: s == _MISSING,
                         "the source to be unreadable", _limit(ctx, 900.0, 60.0))
        assert gone == _MISSING, f"the deleted source reads {gone!r}"
    finally:
        if not deleted:
            _wait_for(lambda: _state(r53, source_id), lambda s: s not in _PENDING,
                      "the create to finish before cleanup", _limit(ctx, 900.0, 60.0))
            try:
                r53.delete_health_check_source(HealthCheckSourceId=source_id)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != _MISSING:
                    raise
            _wait_for(lambda: _state(r53, source_id), lambda s: s == _MISSING,
                      "the source to be deleted", _limit(ctx, 900.0, 30.0))


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
