"""m6i-large-launch-with-three-ena-queues-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "m6i-large-launch-with-three-ena-queues-rejected"
GROUP = "ena-queues"
SERVICES = ["ec2"]

_KIND = "m6i.large"
_MOST = 2
_AMI_REF = "resolve:ssm:/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"


def _teardown(undo, *not_found: str):
    """A cleanup whose failure surfaces; only the given not-found codes are swallowed."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _finish(ec2, ids: list[str]) -> None:
    """Terminate ``ids`` and wait until every one reads terminated."""
    ec2.terminate_instances(InstanceIds=ids)
    t_out = time.monotonic() + 600.0
    while True:
        states = [i["State"]["Name"] for r in ec2.describe_instances(InstanceIds=ids)["Reservations"]
                  for i in r["Instances"]]
        if states and all(s == "terminated" for s in states):
            return
        if time.monotonic() > t_out:
            raise AssertionError(f"instances stuck in {states!r} after 600s")
        time.sleep(2)


def _launch_refused(ctx, ec2, launch) -> tuple[str, str]:
    """(code, message) of a refused launch; an accepted one is torn down and fails the check."""
    try:
        made = launch()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    ids = [i["InstanceId"] for i in made["Instances"]]
    ctx.on_cleanup(_teardown(lambda ids=ids: _finish(ec2, ids), "InvalidInstanceID.NotFound"))
    raise AssertionError(f"the launch should have been refused; it started {len(ids)} instance(s)")


def _queues_at_launch(ctx, ec2, iid: str):
    """Poll the instance until its primary attachment is readable; return its EnaQueueCount."""
    left = ctx.time_left()
    t_out = time.monotonic() + (180.0 if left is None else max(5.0, min(180.0, left - 120.0)))
    last = None
    while True:
        try:
            inst = ec2.describe_instances(InstanceIds=[iid])["Reservations"][0]["Instances"][0]
            nics = [n for n in inst.get("NetworkInterfaces", [])
                    if n["Attachment"]["DeviceIndex"] == 0]
            if nics:
                return nics[0]["Attachment"].get("EnaQueueCount")
            last = inst["State"]["Name"]
        except ClientError as exc:
            # A fresh id may not be readable for a moment.
            if exc.response["Error"]["Code"] != "InvalidInstanceID.NotFound":
                raise
        if time.monotonic() > t_out:
            raise AssertionError(f"no primary interface ever read back; last state {last!r}")
        time.sleep(2)


def _tags(kind: str, value: str) -> dict:
    return {"ResourceType": kind,
            "Tags": [{"Key": "sim2real", "Value": value}, {"Key": "Name", "Value": value}]}


@tags("axis:rejection", "cap:c1", "cap:c5", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """RunInstances of m6i.large launches with EnaQueueCount 2, the per-interface maximum, and
    refuses 3 and 4 with InvalidParameterValue, starting no instance for either request.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ena-queues.html
    """
    ec2 = ctx.client("ec2")
    marker = ctx.unique_name("sim2real-m6iena-")

    where = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_KIND]}])["InstanceTypeOfferings"]}
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in where)
    assert zones, f"no available zone offers {_KIND}; offerings {sorted(where)!r}"

    vpc = ec2.create_vpc(CidrBlock="10.58.0.0/24",
                         TagSpecifications=[_tags("vpc", marker)])["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    subnet = ec2.create_subnet(VpcId=vpc, CidrBlock="10.58.0.0/26", AvailabilityZone=zones[0],
                               TagSpecifications=[_tags("subnet", marker)])["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_subnet(SubnetId=subnet),
                             "InvalidSubnetID.NotFound"))

    def launch(queues: int, label: str):
        return ec2.run_instances(
            ImageId=_AMI_REF, InstanceType=_KIND, MinCount=1, MaxCount=1,
            NetworkInterfaces=[{"DeviceIndex": 0, "SubnetId": subnet, "EnaQueueCount": queues}],
            TagSpecifications=[_tags(k, label) for k in ("instance", "volume", "network-interface")])

    accepted = launch(_MOST, marker)["Instances"][0]["InstanceId"]
    ctx.on_cleanup(_teardown(lambda: _finish(ec2, [accepted]), "InvalidInstanceID.NotFound"))
    queues = _queues_at_launch(ctx, ec2, accepted)
    assert queues == _MOST, f"the launched instance's primary interface reports {queues!r} queues"

    over_limit = ("InvalidParameterValue",
                  "The ENA queue count for an interface on network card 0 exceeds the maximum "
                  f"allowed value of {_MOST}")
    # At launch the per-interface maximum is checked before the power-of-2 rule, so 3 is refused
    # as over the limit rather than as an odd count.
    three = _launch_refused(ctx, ec2, lambda: launch(_MOST + 1, marker))
    assert three == over_limit, f"launching with {_MOST + 1} queues answered {three!r}"
    four = _launch_refused(ctx, ec2, lambda: launch(_MOST * 2, marker))
    assert four == over_limit, f"launching with {_MOST * 2} queues answered {four!r}"

    # Every launch carried the same Name tag, so the tag read must find the accepted instance
    # and nothing else: the refusals started no instance.
    t_out = time.monotonic() + 60.0
    while True:
        pages = ec2.get_paginator("describe_instances").paginate(
            Filters=[{"Name": "tag:Name", "Values": [marker]}])
        labelled = sorted(i["InstanceId"] for page in pages for r in page["Reservations"]
                          for i in r["Instances"])
        if accepted in labelled or time.monotonic() > t_out:
            break
        time.sleep(2)
    assert labelled == [accepted], (
        f"the Name tag read returned {len(labelled)} instance(s), accepted one among them: "
        f"{accepted in labelled}; expected exactly the accepted launch")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
