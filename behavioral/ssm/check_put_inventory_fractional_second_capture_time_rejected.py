"""put-inventory-fractional-second-capture-time-rejected."""
from __future__ import annotations

import json
import time
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-inventory-fractional-second-capture-time-rejected"
GROUP = "inventory-validation"
SERVICES = ["ssm"]

_AMI_PARAM = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_CORE_POLICY = "arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore"
_INSTANCE_TYPE = "t3.micro"
_CAPTURE_PATTERN = (
    "^(20)[0-9][0-9]-(0[1-9]|1[012])-([12][0-9]|3[01]|0[1-9])(T)(2[0-3]|[0-1][0-9])"
    "(:[0-5][0-9])(:[0-5][0-9])(Z)$"
)


def _wait_cap(ctx, cap_s: float) -> float:
    """Seconds a wait may take: ``cap_s``, cut to what the runner leaves, never below 10."""
    left = ctx.time_left()
    if left is None:
        return cap_s
    return max(10.0, min(cap_s, left - 30.0))


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was accepted, answering {answer!r}")


def _gone_on(fn, *codes: str) -> None:
    """Run a delete; return quietly only when it answers one of the resource's not-found codes."""
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in codes:
            raise


def _stamp(moment: datetime) -> str:
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


def _launch_node(ctx) -> str:
    """Start one small instance whose profile lets it register with Systems Manager; return its id."""
    iam = ctx.client("iam")
    ec2 = ctx.client("ec2")
    launched: list[str] = []

    def _after_node(undo) -> None:
        """Run an IAM teardown only once no instance launched with the profile still exists."""
        for iid in launched:
            try:
                found = ec2.describe_instances(InstanceIds=[iid])["Reservations"]
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "InvalidInstanceID.NotFound":
                    continue
                raise
            state = found[0]["Instances"][0]["State"]["Name"] if found else "terminated"
            if state != "terminated":
                raise AssertionError(f"the instance is still {state!r}; its IAM role is kept")
        undo()

    role = ctx.unique_name("sim2real-behav-invnode-")
    iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Principal": {"Service": "ec2.amazonaws.com"},
                        "Action": "sts:AssumeRole",
                    }
                ],
            }
        ),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(
        lambda: _after_node(lambda: _gone_on(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    )
    iam.attach_role_policy(RoleName=role, PolicyArn=_CORE_POLICY)
    ctx.on_cleanup(
        lambda: _after_node(
            lambda: _gone_on(
                lambda: iam.detach_role_policy(RoleName=role, PolicyArn=_CORE_POLICY),
                "NoSuchEntity",
            )
        )
    )

    profile = role
    iam.create_instance_profile(InstanceProfileName=profile)
    ctx.on_cleanup(
        lambda: _after_node(
            lambda: _gone_on(
                lambda: iam.delete_instance_profile(InstanceProfileName=profile), "NoSuchEntity"
            )
        )
    )
    iam.add_role_to_instance_profile(InstanceProfileName=profile, RoleName=role)
    ctx.on_cleanup(
        lambda: _after_node(
            lambda: _gone_on(
                lambda: iam.remove_role_from_instance_profile(
                    InstanceProfileName=profile, RoleName=role
                ),
                "NoSuchEntity",
            )
        )
    )

    net = ctx.network()
    offered = {
        o["Location"]
        for o in ec2.describe_instance_type_offerings(
            LocationType="availability-zone",
            Filters=[{"Name": "instance-type", "Values": [_INSTANCE_TYPE]}],
        )["InstanceTypeOfferings"]
    }
    zones = [z for z in net.availability_zones if z in offered]
    assert zones, f"no zone of the network {net.availability_zones!r} offers {_INSTANCE_TYPE}"
    subnet = net.subnets[zones[0]]

    image = ctx.client("ssm").get_parameter(Name=_AMI_PARAM)["Parameter"]["Value"]
    tag_spec = [{"Key": "sim2real", "Value": CHECK}, {"Key": "Name", "Value": role}]
    launch = dict(
        ImageId=image,
        InstanceType=_INSTANCE_TYPE,
        MinCount=1,
        MaxCount=1,
        SubnetId=subnet,
        IamInstanceProfile={"Name": profile},
        TagSpecifications=[
            {"ResourceType": "instance", "Tags": tag_spec},
            {"ResourceType": "volume", "Tags": tag_spec},
        ],
    )
    # A new instance profile is not usable by RunInstances until IAM propagates it.
    deadline = time.monotonic() + _wait_cap(ctx, 90.0)
    pause = 2.0
    for _ in range(10):
        try:
            instance_id = ec2.run_instances(**launch)["Instances"][0]["InstanceId"]
            launched.append(instance_id)
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValue":
                raise
            if time.monotonic() + pause > deadline:
                raise
            time.sleep(pause)
            pause = min(pause * 2, 16.0)
    else:
        raise AssertionError("RunInstances kept refusing the new instance profile")

    ctx.on_cleanup(lambda iid=instance_id: _terminate(ctx, ec2, iid))
    return instance_id


def _terminate(ctx, ec2, instance_id: str) -> None:
    """Terminate the instance and poll until EC2 reports it terminated, within the time left."""
    _gone_on(
        lambda: ec2.terminate_instances(InstanceIds=[instance_id]), "InvalidInstanceID.NotFound"
    )
    budget_s = _wait_cap(ctx, 240.0)
    deadline = time.monotonic() + budget_s
    state = None
    while True:
        try:
            found = ec2.describe_instances(InstanceIds=[instance_id])["Reservations"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "InvalidInstanceID.NotFound":
                return
            raise
        state = found[0]["Instances"][0]["State"]["Name"] if found else "terminated"
        if state == "terminated":
            return
        if time.monotonic() >= deadline:
            raise AssertionError(
                f"the instance was still {state!r} after {budget_s:.0f}s; its role is kept"
            )
        time.sleep(2.0)


def _await_online(ctx, ssm, instance_id: str) -> None:
    """Poll until Systems Manager reports the node Online, backing off from 2 s."""
    budget_s = _wait_cap(ctx, 600.0)
    deadline = time.monotonic() + budget_s
    pause = 2.0
    seen = None
    while True:
        infos = ssm.describe_instance_information(
            Filters=[{"Key": "InstanceIds", "Values": [instance_id]}]
        )["InstanceInformationList"]
        seen = infos[0]["PingStatus"] if infos else None
        if seen == "Online":
            return
        if time.monotonic() + pause > deadline:
            raise AssertionError(
                f"the node never reported Online within {budget_s:.0f}s; last status {seen!r}"
            )
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)


def _stored(ctx, ssm, instance_id: str, type_name: str, capture_time: str) -> dict:
    """Poll ListInventoryEntries until the type's item carries ``capture_time``; return the answer."""
    budget_s = _wait_cap(ctx, 90.0)
    deadline = time.monotonic() + budget_s
    answer: dict = {}
    while True:
        try:
            answer = ssm.list_inventory_entries(InstanceId=instance_id, TypeName=type_name)
        except ClientError as exc:
            # A new custom type is defined once its first item is processed.
            if exc.response["Error"]["Code"] != "InvalidTypeNameException":
                raise
            answer = {}
        if answer.get("CaptureTime") == capture_time and answer.get("Entries"):
            return answer
        if time.monotonic() >= deadline:
            raise AssertionError(
                f"{type_name} never showed the item captured at {capture_time!r} within "
                f"{budget_s:.0f}s; last answer CaptureTime={answer.get('CaptureTime')!r} "
                f"Entries={answer.get('Entries')!r}"
            )
        time.sleep(2.0)


@tags(
    "axis:rejection",
    "cap:c2",
    "concern:data-plane",
    "concern:negative-classes",
    "depends:aws-managed-policy:AmazonSSMManagedInstanceCore",
    "dp:api",
    "plane:data",
    "resource:account-singleton:ssm-custom-inventory-schemas",
)
def run(ctx) -> None:
    """PutInventory refuses a CaptureTime with fractional seconds and keeps the item already stored,
    while the same instant written as YYYY-MM-DDTHH:MM:SSZ replaces that item on the managed node.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/APIReference/API_InventoryItem.html
    """
    ssm = ctx.client("ssm")
    instance_id = _launch_node(ctx)
    _await_online(ctx, ssm, instance_id)

    type_name = "Custom:" + ctx.unique_name("Sim2RealCapture").replace("-", "")
    base = datetime.now(timezone.utc).replace(microsecond=0) - timedelta(minutes=5)
    first_at = _stamp(base)
    second_at = _stamp(base + timedelta(minutes=1))
    fractional = second_at[:-1] + ".250Z"

    def _item(capture_time: str, marker: str) -> dict:
        return {
            "TypeName": type_name,
            "SchemaVersion": "1.0",
            "CaptureTime": capture_time,
            "Content": [{"Marker": marker}],
        }

    ssm.put_inventory(InstanceId=instance_id, Items=[_item(first_at, "first")])
    # The first item registers the custom type's schema, which outlives the node.
    ctx.on_cleanup(
        lambda: _gone_on(
            lambda: ssm.delete_inventory(TypeName=type_name, SchemaDeleteOption="DeleteSchema"),
            "InvalidTypeNameException",
        )
    )
    held = _stored(ctx, ssm, instance_id, type_name, first_at)
    assert held["Entries"] == [{"Marker": "first"}], f"stored entries {held['Entries']!r}"

    code, message = _refusal(
        lambda: ssm.put_inventory(InstanceId=instance_id, Items=[_item(fractional, "second")])
    )
    where = "items.1.member.captureTime"
    expected = (
        f"2 validation errors detected: Value '{fractional}' at '{where}' failed to satisfy "
        f"constraint: Member must satisfy regular expression pattern: {_CAPTURE_PATTERN}; "
        f"Value '{fractional}' at '{where}' failed to satisfy constraint: Member must have "
        f"length less than or equal to 20"
    )
    assert code == "ValidationException", f"a fractional-second CaptureTime was refused with {code!r}"
    assert message == expected, f"refusal message was {message!r}"

    # Had the refused item been stored, the type would report its CaptureTime and never this one.
    after_refusal = _stored(ctx, ssm, instance_id, type_name, first_at)
    assert after_refusal["Entries"] == [{"Marker": "first"}], (
        f"after the refused write the entries are {after_refusal['Entries']!r}"
    )

    ssm.put_inventory(InstanceId=instance_id, Items=[_item(second_at, "second")])
    replaced = _stored(ctx, ssm, instance_id, type_name, second_at)
    assert replaced["Entries"] == [{"Marker": "second"}], (
        f"the whole-second write left entries {replaced['Entries']!r}"
    )
    assert replaced["SchemaVersion"] == "1.0", f"SchemaVersion {replaced['SchemaVersion']!r}"

    # The node's profile and role are deleted only once the instance is gone.
    _terminate(ctx, ctx.client("ec2"), instance_id)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
