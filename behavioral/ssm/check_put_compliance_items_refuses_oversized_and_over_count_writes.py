"""put-compliance-items-refuses-oversized-and-over-count-writes."""
from __future__ import annotations

import json
import re
import time
from datetime import datetime, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-compliance-items-refuses-oversized-and-over-count-writes"
GROUP = "error-semantics"
SERVICES = ["ssm"]

_AMI_PARAM = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_CORE_POLICY = "arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore"
_INSTANCE_TYPE = "t3.micro"
_LIMIT = 10000
_TITLE = "x" * 500


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _budget_s(ctx, cap_s: float) -> float:
    """``cap_s`` bounded by the time left in the run, with a floor so it never goes negative."""
    left = ctx.time_left()
    return cap_s if left is None else max(5.0, min(cap_s, left - 10.0))


def _error(fn) -> tuple:
    """(Error.Code, Error.Message) that ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _items(count: int, status: str, title: str | None = None) -> list:
    entry = {"Severity": "LOW", "Status": status}
    if title is not None:
        entry["Title"] = title
    return [dict(entry) for _ in range(count)]


def _instance_role(ctx, iam) -> str:
    """An instance profile whose role lets the node register with Systems Manager."""
    role = ctx.unique_name("sim2real-behav-ssm-node-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "ec2.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }
        ],
    }
    iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.attach_role_policy(RoleName=role, PolicyArn=_CORE_POLICY)
    ctx.on_cleanup(
        _teardown(
            lambda: iam.detach_role_policy(RoleName=role, PolicyArn=_CORE_POLICY), "NoSuchEntity"
        )
    )
    iam.create_instance_profile(
        InstanceProfileName=role, Tags=[{"Key": "sim2real", "Value": CHECK}]
    )
    ctx.on_cleanup(
        _teardown(lambda: iam.delete_instance_profile(InstanceProfileName=role), "NoSuchEntity")
    )
    iam.add_role_to_instance_profile(InstanceProfileName=role, RoleName=role)
    ctx.on_cleanup(
        _teardown(
            lambda: iam.remove_role_from_instance_profile(InstanceProfileName=role, RoleName=role),
            "NoSuchEntity",
        )
    )
    return role


def _terminate(ec2, instance_id: str, budget_s: float) -> None:
    """Terminate the node and wait until it is gone, so its profile outlives it."""
    ec2.terminate_instances(InstanceIds=[instance_id])
    deadline = time.monotonic() + budget_s
    while True:
        reservation = ec2.describe_instances(InstanceIds=[instance_id])["Reservations"][0]
        state = reservation["Instances"][0]["State"]["Name"]
        if state == "terminated":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"instance still {state!r} after {budget_s}s of waiting")
        time.sleep(2)


def _launch_node(ctx, ec2, ssm, profile: str) -> str:
    """One managed node of the smallest type in a zone that offers it; returns its id."""
    net = ctx.network()
    offered = {
        o["Location"]
        for o in ec2.describe_instance_type_offerings(
            LocationType="availability-zone",
            Filters=[{"Name": "instance-type", "Values": [_INSTANCE_TYPE]}],
        )["InstanceTypeOfferings"]
    }
    zones = [z for z in net.availability_zones if z in offered]
    assert zones, f"no zone of the network offers {_INSTANCE_TYPE!r}: {net.availability_zones!r}"
    ami = ssm.get_parameter(Name=_AMI_PARAM)["Parameter"]["Value"]

    last = None
    resp = None
    for _ in range(10):
        try:
            resp = ec2.run_instances(
                ImageId=ami,
                InstanceType=_INSTANCE_TYPE,
                MinCount=1,
                MaxCount=1,
                SubnetId=net.subnets[zones[0]],
                IamInstanceProfile={"Name": profile},
                TagSpecifications=[
                    {
                        "ResourceType": "instance",
                        "Tags": [
                            {"Key": "sim2real", "Value": CHECK},
                            {"Key": "Name", "Value": profile},
                        ],
                    }
                ],
            )
            break
        except ClientError as exc:
            # A new instance profile is refused until IAM has propagated it.
            if exc.response["Error"]["Code"] != "InvalidParameterValue":
                raise
            last = exc
            left = ctx.time_left()
            if left is not None and left < 60:
                break
            time.sleep(2)
    assert resp is not None, f"RunInstances kept refusing the new instance profile: {last!r}"
    instance_id = resp["Instances"][0]["InstanceId"]
    assert re.fullmatch(r"i-[0-9a-f]{8,17}", instance_id), (
        f"RunInstances returned an instance id of unexpected shape ({len(instance_id)} chars)"
    )
    ctx.on_cleanup(
        _teardown(
            lambda: _terminate(ec2, instance_id, _budget_s(ctx, 300.0)),
            "InvalidInstanceID.NotFound",
        )
    )
    return instance_id


def _wait_online(ctx, ssm, instance_id: str) -> None:
    deadline = time.monotonic() + _budget_s(ctx, 600.0)
    while True:
        info = ssm.describe_instance_information(
            Filters=[{"Key": "InstanceIds", "Values": [instance_id]}]
        )["InstanceInformationList"]
        if any(i.get("PingStatus") == "Online" for i in info):
            return
        assert time.monotonic() < deadline, (
            f"node never reported Online to Systems Manager; last answer {info!r}"
        )
        time.sleep(2)


def _summary(ssm, instance_id: str):
    """The Patch compliance summary of the node, or None while none is listed."""
    pages = ssm.get_paginator("list_resource_compliance_summaries").paginate(
        Filters=[{"Key": "ComplianceType", "Values": ["Patch"], "Type": "EQUAL"}],
        PaginationConfig={"MaxItems": 500},
    )
    for page in pages:
        for item in page["ResourceComplianceSummaryItems"]:
            if item["ResourceId"] == instance_id and item["ComplianceType"] == "Patch":
                return item
    return None


def _counts(item) -> tuple:
    if item is None:
        return None
    return (
        item["CompliantSummary"]["CompliantCount"],
        item["NonCompliantSummary"]["NonCompliantCount"],
    )


def _wait_counts(ctx, ssm, instance_id: str, want: tuple) -> tuple:
    deadline = time.monotonic() + _budget_s(ctx, 120.0)
    while True:
        got = _counts(_summary(ssm, instance_id))
        if got == want or time.monotonic() > deadline:
            return got
        time.sleep(2)


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:negative-classes",
    "plane:control",
    "depends:aws-managed-policy:AmazonSSMManagedInstanceCore",
)
def run(ctx) -> None:
    """PutComplianceItems refuses a write whose 500-character titles total about 1 MB with the
    800 KB compliance-data cap, and 10,001 items with the item-count bound; the 100 items a legal
    write stored stay as they were.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/APIReference/API_PutComplianceItems.html
    """
    iam = ctx.client("iam")
    ec2 = ctx.client("ec2")
    ssm = ctx.client("ssm")

    profile = _instance_role(ctx, iam)
    instance_id = _launch_node(ctx, ec2, ssm, profile)
    _wait_online(ctx, ssm, instance_id)

    def put(items):
        return ssm.put_compliance_items(
            ResourceId=instance_id,
            ResourceType="ManagedInstance",
            ComplianceType="Patch",
            ExecutionSummary={"ExecutionTime": datetime.now(timezone.utc)},
            Items=items,
        )

    # The legal neighbour of the oversized write: the same titled entry, about 50 KB in all.
    put(_items(100, "COMPLIANT", _TITLE))
    stored = _wait_counts(ctx, ssm, instance_id, (100, 0))
    assert stored == (100, 0), (
        f"after a 100-item write the summary showed (compliant, non-compliant) {stored!r}"
    )

    oversized = _error(lambda: put(_items(2000, "NON_COMPLIANT", _TITLE)))
    assert oversized == (
        "ItemSizeLimitExceededException",
        "Compliance item can have up to 800 KB in total.",
    ), f"a 2000-item titled write was refused with {oversized[0]!r}: {oversized[1][:600]!r}"

    code, message = _error(lambda: put(_items(_LIMIT + 1, "NON_COMPLIANT")))
    # The message echoes every refused entry; grade its fixed head and constraint tail.
    cut = message.rfind("]' ")
    over = (code, message[:37], message[cut + 3 :] if cut >= 0 else message[-120:])
    assert over == (
        "ValidationException",
        "1 validation error detected: Value '[",
        "at 'items' failed to satisfy constraint: "
        "Member must have length less than or equal to 10000",
    ), f"a {_LIMIT + 1}-item write was refused with {code!r}, message ending {message[-300:]!r}"

    after = _counts(_summary(ssm, instance_id))
    assert after == (100, 0), (
        f"the refused writes changed the summary to (compliant, non-compliant) {after!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
