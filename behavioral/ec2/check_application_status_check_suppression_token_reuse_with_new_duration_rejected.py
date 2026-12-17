"""application-status-check-suppression-token-reuse-with-new-duration-rejected."""
from __future__ import annotations

import datetime
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "application-status-check-suppression-token-reuse-with-new-duration-rejected"
GROUP = "idempotency"
SERVICES = ["ec2"]

_KIND = "t3.micro"
_FIRST_S = 1800
_CHANGED_S = 5400


def _launch_subnet(ec2, candidates):
    """First candidate subnet in a zone that offers the instance type, and its VPC id."""
    zones = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_KIND]}])["InstanceTypeOfferings"]}
    usable = [s for s in ec2.describe_subnets(SubnetIds=list(candidates))["Subnets"]
              if s["AvailabilityZone"] in zones]
    assert usable, f"none of the run network's subnets is in a zone offering {_KIND}: {zones!r}"
    return usable[0]["SubnetId"], usable[0]["VpcId"]


def _newest_al2023(ec2) -> str:
    found = ec2.describe_images(Owners=["amazon"], Filters=[
        {"Name": "name", "Values": ["al2023-ami-2023.*-kernel-*-x86_64"]},
        {"Name": "state", "Values": ["available"]}])["Images"]
    assert found, "this region publishes no available Amazon Linux 2023 x86_64 image"
    return sorted(found, key=lambda i: i["CreationDate"])[-1]["ImageId"]


def _stop_instance(ec2, iid):
    """Terminate, then wait for terminated so the security group can go next."""
    try:
        ec2.terminate_instances(InstanceIds=[iid])
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidInstanceID.NotFound":
            raise
    ec2.get_waiter("instance_terminated").wait(
        InstanceIds=[iid], WaiterConfig={"Delay": 2, "MaxAttempts": 90})


def _drop_group(ec2, gid):
    try:
        ec2.delete_security_group(GroupId=gid)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidGroup.NotFound":
            raise


def _window(resp, iid):
    """(SuppressAt, ResumeAt) of the one successful entry for ``iid``."""
    assert resp.get("UnsuccessfulResults", []) == [], (
        f"UnsuccessfulResults was not empty: {resp.get('UnsuccessfulResults')!r}")
    rows = [r for r in resp.get("SuccessfulResults", []) if r.get("InstanceId") == iid]
    assert len(rows) == 1, f"wanted exactly one successful entry for the instance: {resp!r}"
    return rows[0]["SuppressAt"], rows[0]["ResumeAt"]


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a success fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was accepted where a refusal was expected: {answer!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A ClientToken already used for EnableApplicationStatusCheckSuppression is refused with
    IdempotentParameterMismatch when DurationSeconds changes; the token still replays its first
    window, and the changed duration under a new token is accepted.
    """
    ec2 = ctx.client("ec2")
    label = ctx.unique_name("sim2real-behav-ec2-asct-")
    subnet, vpc = _launch_subnet(ec2, ctx.network().subnet_ids)
    marks = [{"Key": "sim2real", "Value": CHECK}, {"Key": "Name", "Value": label}]

    gid = ec2.create_security_group(
        GroupName=label, Description="sim2real group with no ingress rules", VpcId=vpc,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": marks}],
    )["GroupId"]
    ctx.on_cleanup(lambda g=gid: _drop_group(ec2, g))

    iid = ec2.run_instances(
        ImageId=_newest_al2023(ec2), InstanceType=_KIND, MinCount=1, MaxCount=1,
        SubnetId=subnet, SecurityGroupIds=[gid],
        TagSpecifications=[{"ResourceType": "instance", "Tags": marks},
                           {"ResourceType": "volume", "Tags": marks}],
    )["Instances"][0]["InstanceId"]
    ctx.on_cleanup(lambda i=iid: _stop_instance(ec2, i))
    ec2.get_waiter("instance_running").wait(
        InstanceIds=[iid], WaiterConfig={"Delay": 2, "MaxAttempts": 90})

    token = str(uuid.uuid4())
    start, end = _window(ec2.enable_application_status_check_suppression(
        InstanceIds=[iid], DurationSeconds=_FIRST_S, ClientToken=token), iid)

    got = _refusal(lambda: ec2.enable_application_status_check_suppression(
        InstanceIds=[iid], DurationSeconds=_CHANGED_S, ClientToken=token))
    assert got == ("IdempotentParameterMismatch", f"Wrong arguments for request with token {token}"), (
        f"a changed DurationSeconds under a used token answered {got!r}")

    # The refused request did not take the token over: it still replays the first window.
    again = _window(ec2.enable_application_status_check_suppression(
        InstanceIds=[iid], DurationSeconds=_FIRST_S, ClientToken=token), iid)
    assert again == (start, end), f"the token now replays {again!r}, not {(start, end)!r}"

    # Legal neighbour: the same changed duration under a token of its own is accepted.
    kept, later = _window(ec2.enable_application_status_check_suppression(
        InstanceIds=[iid], DurationSeconds=_CHANGED_S, ClientToken=str(uuid.uuid4())), iid)
    assert kept == start, f"the accepted call moved SuppressAt to {kept!r} from {start!r}"
    assert later - end > datetime.timedelta(seconds=_CHANGED_S - _FIRST_S), (
        f"ResumeAt {later!r} is not {_CHANGED_S} s past a time after {end - datetime.timedelta(seconds=_FIRST_S)!r}")

    stopped_at, _ = _window(ec2.disable_application_status_check_suppression(InstanceIds=[iid]), iid)
    assert stopped_at == start, f"disable reported a window from {stopped_at!r}, not {start!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
