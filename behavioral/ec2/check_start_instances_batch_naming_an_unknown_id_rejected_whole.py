"""start-instances-batch-naming-an-unknown-id-rejected-whole."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-instances-batch-naming-an-unknown-id-rejected-whole"
GROUP = "instance-state"
SERVICES = ["ec2"]

_AMI_PARAM = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_TYPE = "t3.micro"
# Well-formed (i- and 17 hex digits) and never issued.
_GHOST = "i-00000000000000003"


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success raises naming its answer."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused, but it returned {result!r}")


def _teardown(undo, *not_found):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _deadline(ctx, cap):
    left = ctx.time_left()
    budget = cap if left is None else max(5.0, min(cap, left - 90.0))
    return time.monotonic() + budget


def _state(ec2, iid):
    try:
        resp = ec2.describe_instances(InstanceIds=[iid])
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidInstanceID.NotFound":
            return None  # a just-launched id can read as unknown for a moment
        raise
    return resp["Reservations"][0]["Instances"][0]["State"]["Name"]


def _wait_state(ctx, ec2, iid, want, cap=600.0):
    end = _deadline(ctx, cap)
    seen = None
    while True:
        seen = _state(ec2, iid)
        if seen == want:
            return
        if time.monotonic() > end:
            raise AssertionError(f"instance never reached {want!r}; last state {seen!r}")
        time.sleep(2)


def _delete_with_backoff(fn, not_found):
    """Deletes that may answer DependencyViolation while a terminated instance's interface lets go."""
    delay = 2.0
    for attempt in range(8):
        try:
            fn()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == not_found:
                return
            if code != "DependencyViolation" or attempt == 7:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 15.0)


def _terminate(ec2, iid):
    ec2.terminate_instances(InstanceIds=[iid])
    end = time.monotonic() + 240
    while True:
        if _state(ec2, iid) in ("terminated", None):
            return
        if time.monotonic() > end:
            raise AssertionError("the instance did not terminate within 240 s")
        time.sleep(2)


def _zone(ec2):
    offered = {
        o["Location"]
        for o in ec2.describe_instance_type_offerings(
            LocationType="availability-zone",
            Filters=[{"Name": "instance-type", "Values": [_TYPE]}],
        )["InstanceTypeOfferings"]
    }
    usable = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}]
        )["AvailabilityZones"]
        if z["ZoneName"] in offered
    )
    assert usable, f"no available zone offers {_TYPE}; offerings were {sorted(offered)!r}"
    return usable[0]


def _spec(kind, name):
    return [{"ResourceType": kind, "Tags": [{"Key": "Name", "Value": name},
                                           {"Key": "sim2real", "Value": CHECK}]}]


@tags("axis:rejection", "cap:c4", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """StartInstances naming a stopped instance beside an unknown id is refused whole with
    InvalidInstanceID.NotFound, and the stopped instance stays stopped until it is started alone.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_StartInstances.html
    Reference: https://docs.aws.amazon.com/ec2/latest/devguide/errors-overview.html
    """
    ec2 = ctx.client("ec2")
    ssm = ctx.client("ssm")
    name = ctx.unique_name("sim2real-startbatch-")

    ami = ssm.get_parameter(Name=_AMI_PARAM)["Parameter"]["Value"]
    assert ami.startswith("ami-"), f"{_AMI_PARAM} resolved to {ami!r}, not an AMI id"

    vpc = ec2.create_vpc(CidrBlock="10.71.0.0/16", TagSpecifications=_spec("vpc", name))["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: _delete_with_backoff(
        lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"), "InvalidVpcID.NotFound"))
    subnet = ec2.create_subnet(
        VpcId=vpc, CidrBlock="10.71.1.0/24", AvailabilityZone=_zone(ec2),
        TagSpecifications=_spec("subnet", name),
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda: _delete_with_backoff(
        lambda: ec2.delete_subnet(SubnetId=subnet), "InvalidSubnetID.NotFound"),
        "InvalidSubnetID.NotFound"))
    sg = ec2.create_security_group(
        GroupName=name, Description="sim2real start batch check, no ingress", VpcId=vpc,
        TagSpecifications=_spec("security-group", name),
    )["GroupId"]
    ctx.on_cleanup(_teardown(lambda: _delete_with_backoff(
        lambda: ec2.delete_security_group(GroupId=sg), "InvalidGroup.NotFound"),
        "InvalidGroup.NotFound"))

    launched = ec2.run_instances(
        ImageId=ami, InstanceType=_TYPE, MinCount=1, MaxCount=1, SubnetId=subnet,
        SecurityGroupIds=[sg], TagSpecifications=_spec("instance", name) + _spec("volume", name),
    )["Instances"][0]["InstanceId"]
    ctx.on_cleanup(_teardown(lambda: _terminate(ec2, launched), "InvalidInstanceID.NotFound"))
    assert launched.startswith("i-") and len(launched) == 19, f"instance id has shape {len(launched)} chars"

    _wait_state(ctx, ec2, launched, "running")
    ec2.stop_instances(InstanceIds=[launched])
    _wait_state(ctx, ec2, launched, "stopped")

    code, message = _refusal(lambda: ec2.start_instances(InstanceIds=[launched, _GHOST]))
    assert (code, message) == (
        "InvalidInstanceID.NotFound", f"The instance ID '{_GHOST}' does not exist"
    ), f"a batch naming an unknown id answered {(code, message)!r}"

    # Five reads over about eight seconds: a batch that started the known instance anyway shows
    # pending or running here.
    held = []
    for _ in range(5):
        held.append(_state(ec2, launched))
        time.sleep(2)
    assert held == ["stopped"] * 5, f"after the refused batch the instance read {held!r}"

    started = ec2.start_instances(InstanceIds=[launched])["StartingInstances"]
    assert [s["InstanceId"] for s in started] == [launched], (
        f"starting the instance alone reported {len(started)} state change(s)"
    )
    assert started[0]["PreviousState"]["Name"] == "stopped", (
        f"the lone start reported previous state {started[0]['PreviousState']['Name']!r}"
    )
    _wait_state(ctx, ec2, launched, "running")
    _terminate(ec2, launched)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
