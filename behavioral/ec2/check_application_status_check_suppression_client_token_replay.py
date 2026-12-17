"""application-status-check-suppression-client-token-replay."""
from __future__ import annotations

import datetime
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "application-status-check-suppression-client-token-replay"
GROUP = "idempotency"
SERVICES = ["ec2"]

_TYPE = "t3.micro"
_SECONDS = 3600


def _pick_subnet(ec2, subnet_ids):
    """A run-network subnet whose zone offers the instance type, with its VPC."""
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_TYPE]}])["InstanceTypeOfferings"]}
    for sn in ec2.describe_subnets(SubnetIds=list(subnet_ids))["Subnets"]:
        if sn["AvailabilityZone"] in offered:
            return sn["SubnetId"], sn["VpcId"]
    raise AssertionError(f"no subnet of the run network sits in a zone offering {_TYPE}")


def _image(ec2) -> str:
    images = ec2.describe_images(Owners=["amazon"], Filters=[
        {"Name": "name", "Values": ["al2023-ami-2023.*-kernel-*-x86_64"]},
        {"Name": "state", "Values": ["available"]}])["Images"]
    assert images, "no Amazon Linux 2023 x86_64 image is published in this region"
    return max(images, key=lambda i: i["CreationDate"])["ImageId"]


def _terminate(ec2, instance_id):
    try:
        ec2.terminate_instances(InstanceIds=[instance_id])
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidInstanceID.NotFound":
            raise
    ec2.get_waiter("instance_terminated").wait(
        InstanceIds=[instance_id], WaiterConfig={"Delay": 2, "MaxAttempts": 90})


def _delete_group(ec2, group_id):
    try:
        ec2.delete_security_group(GroupId=group_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidGroup.NotFound":
            raise


def _entry(resp, instance_id):
    """The instance's SuccessfulResults entry, asserting nothing landed in UnsuccessfulResults."""
    assert resp.get("UnsuccessfulResults", []) == [], (
        f"unexpected UnsuccessfulResults: {resp.get('UnsuccessfulResults')!r}")
    hits = [r for r in resp.get("SuccessfulResults", []) if r.get("InstanceId") == instance_id]
    assert len(hits) == 1, f"expected one SuccessfulResults entry for the instance, got {resp!r}"
    return hits[0]["SuppressAt"], hits[0]["ResumeAt"]


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """Re-sending EnableApplicationStatusCheckSuppression with its ClientToken returns the first
    window unchanged, while a new token keeps SuppressAt and moves ResumeAt later; disabling
    suppression then ends that same window early.
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-behav-ec2-ascs-")
    subnet_id, vpc_id = _pick_subnet(ec2, ctx.network().subnet_ids)

    group_id = ec2.create_security_group(
        GroupName=name, Description="sim2real instance with no inbound access", VpcId=vpc_id,
        TagSpecifications=[{"ResourceType": "security-group",
                            "Tags": [{"Key": "sim2real", "Value": CHECK}, {"Key": "Name", "Value": name}]}],
    )["GroupId"]
    ctx.on_cleanup(lambda gid=group_id: _delete_group(ec2, gid))

    instance_id = ec2.run_instances(
        ImageId=_image(ec2), InstanceType=_TYPE, MinCount=1, MaxCount=1, SubnetId=subnet_id,
        SecurityGroupIds=[group_id],
        TagSpecifications=[{"ResourceType": rt, "Tags": [{"Key": "sim2real", "Value": CHECK},
                                                         {"Key": "Name", "Value": name}]}
                           for rt in ("instance", "volume")],
    )["Instances"][0]["InstanceId"]
    ctx.on_cleanup(lambda iid=instance_id: _terminate(ec2, iid))
    ec2.get_waiter("instance_running").wait(
        InstanceIds=[instance_id], WaiterConfig={"Delay": 2, "MaxAttempts": 90})

    token = str(uuid.uuid4())
    first_at, first_resume = _entry(ec2.enable_application_status_check_suppression(
        InstanceIds=[instance_id], DurationSeconds=_SECONDS, ClientToken=token), instance_id)
    assert first_resume - first_at == datetime.timedelta(seconds=_SECONDS), (
        f"window {first_at!r}..{first_resume!r} is not the {_SECONDS} s requested")

    # The same token and arguments replay the first answer instead of re-suppressing.
    replay = _entry(ec2.enable_application_status_check_suppression(
        InstanceIds=[instance_id], DurationSeconds=_SECONDS, ClientToken=token), instance_id)
    assert replay == (first_at, first_resume), (
        f"replay returned {replay!r}, expected the first window {(first_at, first_resume)!r}")

    # A new token is a new request: the window keeps its start and its end moves later, which
    # shows the clock advanced across the replay above.
    fresh_at, fresh_resume = _entry(ec2.enable_application_status_check_suppression(
        InstanceIds=[instance_id], DurationSeconds=_SECONDS, ClientToken=str(uuid.uuid4())),
        instance_id)
    assert fresh_at == first_at, f"a new token restarted the window at {fresh_at!r}, not {first_at!r}"
    assert fresh_resume > first_resume, (
        f"a new token left ResumeAt at {fresh_resume!r}, not later than {first_resume!r}")

    ended_at, ended_resume = _entry(
        ec2.disable_application_status_check_suppression(InstanceIds=[instance_id]), instance_id)
    assert ended_at == first_at, f"disable reported a window starting {ended_at!r}, not {first_at!r}"
    assert first_at <= ended_resume < fresh_resume, (
        f"disable ended the window at {ended_resume!r}, outside {first_at!r}..{fresh_resume!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
