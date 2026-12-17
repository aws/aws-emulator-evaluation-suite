"""monitor-instances-dry-run-rejected-leaves-basic-monitoring."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "monitor-instances-dry-run-rejected-leaves-basic-monitoring"
GROUP = "detailed-monitoring"
SERVICES = ["ec2"]

_SIZE = "t3.micro"


def _error_of(call):
    """The (code, message) ``call`` is refused with; an accepted call fails the check."""
    try:
        reply = call()
    except ClientError as err:
        return err.response["Error"]["Code"], err.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call was accepted: {reply!r}")


def _gone_ok(call, code):
    def undo():
        try:
            call()
        except ClientError as err:
            if err.response["Error"]["Code"] != code:
                raise
    return undo


def _patient_delete(call, code):
    """Delete a network resource, waiting out a DependencyViolation with backoff."""
    def undo():
        pause = 2.0
        for n in range(10):
            try:
                call()
                return
            except ClientError as err:
                got = err.response["Error"]["Code"]
                if got == code:
                    return
                if got != "DependencyViolation" or n == 9:
                    raise
            time.sleep(pause)
            pause = min(2 * pause, 20.0)
    return undo


def _place(ec2):
    zones_with_type = set()
    for page in ec2.get_paginator("describe_instance_type_offerings").paginate(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_SIZE]}],
    ):
        zones_with_type |= {row["Location"] for row in page["InstanceTypeOfferings"]}
    live = ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}]
    )["AvailabilityZones"]
    picks = sorted(z["ZoneName"] for z in live if z["ZoneName"] in zones_with_type)
    assert picks, f"no available zone offers {_SIZE!r} (offered: {sorted(zones_with_type)!r})"
    return picks[0]


def _ami(ec2):
    imgs = ec2.describe_images(
        Owners=["amazon"],
        Filters=[
            {"Name": "state", "Values": ["available"]},
            {"Name": "architecture", "Values": ["x86_64"]},
            {"Name": "name", "Values": ["al2023-ami-2023.*-kernel-*-x86_64"]},
        ],
    )["Images"]
    assert imgs, "found no available Amazon Linux 2023 x86_64 image owned by Amazon"
    imgs.sort(key=lambda img: img["CreationDate"])
    return imgs[-1]["ImageId"]


def _look(ec2, iid):
    """(instance state, monitoring state), or None while the new id is not yet readable."""
    try:
        res = ec2.describe_instances(InstanceIds=[iid])["Reservations"]
    except ClientError as err:
        if err.response["Error"]["Code"] == "InvalidInstanceID.NotFound":
            return None
        raise
    rows = [inst for r in res for inst in r["Instances"]]
    assert len(rows) == 1, f"DescribeInstances returned {len(rows)} instances for one id"
    return rows[0]["State"]["Name"], rows[0]["Monitoring"]["State"]


def _wait_for(ec2, iid, target, budget_s=300.0):
    end = time.monotonic() + budget_s
    while True:
        cur = _look(ec2, iid)
        if cur == target:
            return
        if time.monotonic() > end:
            raise AssertionError(f"instance shows {cur!r}, expected {target!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """MonitorInstances with DryRun is refused DryRunOperation and leaves the instance on basic
    monitoring; the same request without DryRun then enables detailed monitoring.

    Reference: https://docs.aws.amazon.com/ec2/latest/devguide/example_ec2_MonitorInstances_section.html
    """
    ec2 = ctx.client("ec2")
    label = [{"Key": "sim2real", "Value": CHECK}]
    where = _place(ec2)

    vpc = ec2.create_vpc(
        CidrBlock="10.76.0.0/16", TagSpecifications=[{"ResourceType": "vpc", "Tags": label}]
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_patient_delete(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    subnet = ec2.create_subnet(
        VpcId=vpc, CidrBlock="10.76.12.0/24", AvailabilityZone=where,
        TagSpecifications=[{"ResourceType": "subnet", "Tags": label}],
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(
        _patient_delete(lambda: ec2.delete_subnet(SubnetId=subnet), "InvalidSubnetID.NotFound")
    )

    iid = ec2.run_instances(
        ImageId=_ami(ec2), InstanceType=_SIZE, MinCount=1, MaxCount=1, SubnetId=subnet,
        TagSpecifications=[
            {"ResourceType": "instance", "Tags": label},
            {"ResourceType": "volume", "Tags": label},
        ],
    )["Instances"][0]["InstanceId"]

    def _end(one=iid):
        _gone_ok(lambda: ec2.terminate_instances(InstanceIds=[one]), "InvalidInstanceID.NotFound")()
        stop_at = time.monotonic() + 400
        while True:
            now = _look(ec2, one)
            if now is None or now[0] == "terminated":
                return
            if time.monotonic() > stop_at:
                raise AssertionError(f"instance remains {now!r} after TerminateInstances")
            time.sleep(2)

    ctx.on_cleanup(_end)
    assert iid.startswith("i-"), f"RunInstances answered instance id {iid!r}"
    _wait_for(ec2, iid, ("running", "disabled"))

    refused = _error_of(lambda: ec2.monitor_instances(InstanceIds=[iid], DryRun=True))
    assert refused == (
        "DryRunOperation", "Request would have succeeded, but DryRun flag is set."
    ), f"MonitorInstances with DryRun answered {refused!r}"

    for _ in range(3):
        now = _look(ec2, iid)
        assert now == ("running", "disabled"), (
            f"after the dry run the instance shows {now!r}, expected basic monitoring kept"
        )

    reply = ec2.monitor_instances(InstanceIds=[iid])["InstanceMonitorings"]
    assert [m["InstanceId"] for m in reply] == [iid], (
        f"MonitorInstances answered entries for {[m.get('InstanceId') for m in reply]!r}"
    )
    _wait_for(ec2, iid, ("running", "enabled"))


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
