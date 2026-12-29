"""run-instances-changed-retry-after-termination-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "run-instances-changed-retry-after-termination-rejected"
GROUP = "idempotency"
SERVICES = ["ec2"]

_TYPE = "t3.micro"
_OTHER_TYPE = "t3.nano"


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises with its answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call succeeded: {answer!r}")


def _al2023_image(ec2) -> str:
    """The newest Amazon-owned Amazon Linux 2023 x86_64 EBS image."""
    images = ec2.describe_images(
        Owners=["amazon"],
        Filters=[
            {"Name": "name", "Values": ["al2023-ami-2023.*-kernel-6.1-x86_64"]},
            {"Name": "state", "Values": ["available"]},
            {"Name": "root-device-type", "Values": ["ebs"]},
        ],
    )["Images"]
    assert images, "no Amazon-owned Amazon Linux 2023 x86_64 image is listed in this Region"
    return max(images, key=lambda i: i["CreationDate"])["ImageId"]


def _subnet_for_types(ec2, net, wanted) -> str:
    """A subnet of the run network whose zone offers every instance type in ``wanted``."""
    zones = list(net.availability_zones)
    for itype in wanted:
        offered = {
            o["Location"]
            for o in ec2.describe_instance_type_offerings(
                LocationType="availability-zone",
                Filters=[{"Name": "instance-type", "Values": [itype]}],
            )["InstanceTypeOfferings"]
        }
        zones = [z for z in zones if z in offered]
    assert zones, f"no zone of the network offers all of {wanted!r}"
    return net.subnets[zones[0]]


def _state(ec2, instance_id: str) -> str:
    reservations = ec2.describe_instances(InstanceIds=[instance_id])["Reservations"]
    return reservations[0]["Instances"][0]["State"]["Name"]


def _wait_terminated(ec2, instance_id: str, budget_s: float) -> None:
    deadline = time.monotonic() + budget_s
    last = None
    while True:
        try:
            last = _state(ec2, instance_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidInstanceID.NotFound":
                raise
            last = "not-visible"
        if last == "terminated":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"instance still {last!r} after {budget_s:.0f}s of polling")
        time.sleep(2)


def _terminate(ec2, instance_id: str) -> None:
    try:
        ec2.terminate_instances(InstanceIds=[instance_id])
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidInstanceID.NotFound":
            raise
        return
    _wait_terminated(ec2, instance_id, 240.0)


def _token_holders(ec2, token: str) -> list:
    return [
        (i["InstanceId"], i["State"]["Name"])
        for r in ec2.describe_instances(
            Filters=[{"Name": "client-token", "Values": [token]}]
        )["Reservations"]
        for i in r["Instances"]
    ]


def _terminate_token_holders(ec2, token: str) -> None:
    """Terminate whatever still runs under ``token``, so a launch that was not refused is undone."""
    for iid, state in _token_holders(ec2, token):
        if state != "terminated":
            _terminate(ec2, iid)


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A client token stays bound to its launch after the instance terminates: a retry with a
    different instance type is refused with IdempotentParameterMismatch and launches nothing.

    Reference: https://docs.aws.amazon.com/ec2/latest/devguide/ec2-api-idempotency.html
    """
    ec2 = ctx.client("ec2")
    subnet = _subnet_for_types(ec2, ctx.network(), [_TYPE, _OTHER_TYPE])
    image = _al2023_image(ec2)
    token = ctx.unique_name("sim2real-behav-tok-")
    ctx.on_cleanup(lambda t=token: _terminate_token_holders(ec2, t))

    def launch(itype: str):
        return ec2.run_instances(
            ImageId=image,
            InstanceType=itype,
            MinCount=1,
            MaxCount=1,
            SubnetId=subnet,
            ClientToken=token,
            TagSpecifications=[
                {"ResourceType": "instance", "Tags": [{"Key": "sim2real", "Value": CHECK}]},
                {"ResourceType": "volume", "Tags": [{"Key": "sim2real", "Value": CHECK}]},
            ],
        )

    first_id = launch(_TYPE)["Instances"][0]["InstanceId"]
    ctx.on_cleanup(lambda iid=first_id: _terminate(ec2, iid))
    assert first_id.startswith("i-"), f"RunInstances returned instance id {first_id!r}"

    ec2.terminate_instances(InstanceIds=[first_id])
    left = ctx.time_left()
    left = 900.0 if left is None else left
    _wait_terminated(ec2, first_id, max(30.0, min(600.0, left - 300.0)))

    same = [i["InstanceId"] for i in launch(_TYPE)["Instances"]]
    assert same == [first_id], f"the identical retry after termination answered {same!r}"

    got = _refusal(lambda: launch(_OTHER_TYPE))
    assert got == (
        "IdempotentParameterMismatch",
        "Arguments on this idempotent request are inconsistent with arguments used in "
        "previous request(s).",
    ), f"the retry with instance type {_OTHER_TYPE!r} was refused with {got!r}"

    holders = _token_holders(ec2, token)
    assert holders == [(first_id, "terminated")], (
        f"instances holding the token after the refused retry: {holders!r}"
    )

    again = [i["InstanceId"] for i in launch(_TYPE)["Instances"]]
    assert again == [first_id], f"the identical retry after the refusal answered {again!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
