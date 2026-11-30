"""delete-inventory-client-token-replay-starts-no-second-deletion."""
from __future__ import annotations

import json
import time
import uuid
from datetime import datetime, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-inventory-client-token-replay-starts-no-second-deletion"
GROUP = "inventory"
SERVICES = ["ssm"]

_AMI = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_CORE = "arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore"


def _wait_s(ctx, cap: float) -> float:
    """``cap`` seconds, or less when the runner stops the check sooner."""
    left = ctx.time_left()
    return cap if left is None else max(1.0, min(cap, left - 10.0))


def _until(ctx, what: str, read, done, *, timeout_s: float):
    """Read until ``done(value)``; raise naming ``what`` and the last value at the deadline."""
    deadline = time.monotonic() + _wait_s(ctx, timeout_s)
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen in time; last read {value!r}")
        time.sleep(2.0)


def _ignore(codes, fn) -> None:
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in codes:
            raise


def _terminate(ctx, ec2, instance_id: str) -> None:
    """Terminate the node and wait until it is gone, so its profile outlives it."""
    _ignore(("InvalidInstanceID.NotFound",), lambda: ec2.terminate_instances(InstanceIds=[instance_id]))
    ec2.get_waiter("instance_terminated").wait(
        InstanceIds=[instance_id],
        WaiterConfig={"Delay": 2, "MaxAttempts": max(1, int(_wait_s(ctx, 240.0) // 2))},
    )


def _managed_node(ctx) -> str:
    """Launch a t3.micro with an SSM instance profile and return its id once it reports Online."""
    ec2, iam, ssm = ctx.client("ec2"), ctx.client("iam"), ctx.client("ssm")
    role = ctx.unique_name("sim2real-inv-node-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"}, "Action": "sts:AssumeRole"}]}
    iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                    Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(lambda: _ignore(("NoSuchEntity",), lambda: iam.delete_role(RoleName=role)))
    iam.attach_role_policy(RoleName=role, PolicyArn=_CORE)
    ctx.on_cleanup(lambda: _ignore(("NoSuchEntity",), lambda: iam.detach_role_policy(RoleName=role, PolicyArn=_CORE)))
    iam.create_instance_profile(InstanceProfileName=role, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(lambda: _ignore(("NoSuchEntity",), lambda: iam.delete_instance_profile(InstanceProfileName=role)))
    iam.add_role_to_instance_profile(InstanceProfileName=role, RoleName=role)
    ctx.on_cleanup(lambda: _ignore(("NoSuchEntity",), lambda: iam.remove_role_from_instance_profile(
        InstanceProfileName=role, RoleName=role)))

    image = ssm.get_parameter(Name=_AMI)["Parameter"]["Value"]
    subnet = ctx.network().subnet_ids[0]
    launch = dict(
        ImageId=image, InstanceType="t3.micro", MinCount=1, MaxCount=1, SubnetId=subnet,
        IamInstanceProfile={"Name": role},
        MetadataOptions={"HttpTokens": "required", "HttpEndpoint": "enabled"},
        TagSpecifications=[{"ResourceType": "instance", "Tags": [
            {"Key": "sim2real", "Value": CHECK}, {"Key": "Name", "Value": role}]}],
    )
    instance_id = None
    for attempt in range(8):  # a new instance profile takes a few seconds to become usable
        try:
            instance_id = ec2.run_instances(**launch)["Instances"][0]["InstanceId"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValue" or attempt == 7:
                raise
            time.sleep(min(2.0 * 2 ** attempt, 15.0))
    ctx.on_cleanup(lambda iid=instance_id: _terminate(ctx, ec2, iid))

    def ping():
        info = ssm.describe_instance_information(
            Filters=[{"Key": "InstanceIds", "Values": [instance_id]}])["InstanceInformationList"]
        return info[0].get("PingStatus") if info else None

    _until(ctx, "the node registering as Online", ping, lambda s: s == "Online", timeout_s=600.0)
    return instance_id


def _entries(ssm, instance_id: str, type_name: str) -> list:
    try:
        return ssm.list_inventory_entries(InstanceId=instance_id, TypeName=type_name)["Entries"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidTypeNameException":
            return []  # the type is not indexed yet
        raise


def _deletions_of(ssm, type_name: str) -> list[dict]:
    """Every DescribeInventoryDeletions record for one inventory type, across all pages."""
    found, kwargs = [], {"MaxResults": 50}
    while True:
        page = ssm.describe_inventory_deletions(**kwargs)
        found.extend(d for d in page["InventoryDeletions"] if d["TypeName"] == type_name)
        if not page.get("NextToken"):
            return found
        kwargs["NextToken"] = page["NextToken"]


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data",
      "resource:account-singleton:ssm-custom-inventory-schemas",
      "depends:aws-managed-policy:AmazonSSMManagedInstanceCore")
def run(ctx) -> None:
    """DeleteInventory replayed with the same ClientToken and parameters returns the first call's
    DeletionId and records no second deletion, while the node's inventory data is still removed.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/APIReference/API_DeleteInventory.html
    """
    ssm = ctx.client("ssm")
    node = _managed_node(ctx)

    type_name = "Custom:S2rReplay" + uuid.uuid4().hex[:10]
    ctx.on_cleanup(lambda: _ignore(("InvalidTypeNameException",), lambda: ssm.delete_inventory(
        TypeName=type_name, SchemaDeleteOption="DeleteSchema")))
    ssm.put_inventory(InstanceId=node, Items=[{
        "TypeName": type_name, "SchemaVersion": "1.0",
        "CaptureTime": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "Content": [{"Rack": "R12", "Slot": "4"}],
    }])
    rows = _until(ctx, "the custom inventory entry becoming listable",
                  lambda: _entries(ssm, node, type_name), lambda e: len(e) == 1, timeout_s=120.0)
    assert rows == [{"Rack": "R12", "Slot": "4"}], f"listed entry {rows!r}, put Rack=R12 Slot=4"

    token = str(uuid.uuid4())
    first = ssm.delete_inventory(TypeName=type_name, ClientToken=token)
    replay = ssm.delete_inventory(TypeName=type_name, ClientToken=token)
    assert first["TypeName"] == type_name and replay["TypeName"] == type_name, (
        f"DeleteInventory echoed TypeName {first['TypeName']!r} then {replay['TypeName']!r}, sent {type_name!r}"
    )
    assert replay["DeletionId"] == first["DeletionId"], (
        "the replay with the same ClientToken returned a different DeletionId than the first call"
    )

    done = _until(
        ctx, "the deletion reaching Complete",
        lambda: ssm.describe_inventory_deletions(DeletionId=first["DeletionId"])["InventoryDeletions"],
        lambda d: len(d) == 1 and d[0]["LastStatus"] == "Complete", timeout_s=900.0,
    )
    assert done[0]["LastStatus"] == "Complete", f"deletion ended {done[0]['LastStatus']!r}: {done[0]!r}"
    assert done[0]["TypeName"] == type_name, f"deletion record names {done[0]['TypeName']!r}"

    records = _deletions_of(ssm, type_name)
    ids = [d["DeletionId"] for d in records]
    assert ids == [first["DeletionId"]], (
        f"{len(ids)} deletion record(s) exist for the type after a call and its replay; expected the one"
    )
    left = _until(ctx, "the node's entries emptying", lambda: _entries(ssm, node, type_name),
                  lambda e: e == [], timeout_s=120.0)
    assert left == [], f"inventory entries remain after the deletion completed: {left!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
