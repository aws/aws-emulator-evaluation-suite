"""association-executions-list-each-run-once-and-filter-by-created-time."""
from __future__ import annotations

import json
import time
from datetime import timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "association-executions-list-each-run-once-and-filter-by-created-time"
GROUP = "pagination"
SERVICES = ["ssm"]

_CORE_POLICY = "arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore"
_RUN_DONE = {"Success", "Failed", "TimedOut", "Cancelled", "Skipped"}


def _wait_budget(ctx, reserve_s: float, default_s: float = 900.0) -> float:
    """The time left less ``reserve_s`` for the steps after a wait, but never under half the time left."""
    left = ctx.time_left()
    left = default_s if left is None else left
    return max(left - reserve_s, left / 2)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes are swallowed."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait(probe, ok, budget_s: float, what: str):
    """Poll ``probe()`` every 2 s until ``ok(value)``; raise naming ``what`` when time runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        value = probe()
        if ok(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _managed_node(ctx) -> str:
    """Launch one small instance whose agent registers with Systems Manager; torn down at cleanup."""
    iam, ec2, ssm = ctx.client("iam"), ctx.client("ec2"), ctx.client("ssm")
    tag = [{"Key": "sim2real", "Value": CHECK}]
    role = ctx.unique_name("sim2real-nodecore-")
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
    iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust), Tags=tag)
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.attach_role_policy(RoleName=role, PolicyArn=_CORE_POLICY)
    ctx.on_cleanup(
        _teardown(
            lambda: iam.detach_role_policy(RoleName=role, PolicyArn=_CORE_POLICY), "NoSuchEntity"
        )
    )
    profile = ctx.unique_name("sim2real-nodeprof-")
    iam.create_instance_profile(InstanceProfileName=profile, Tags=tag)
    ctx.on_cleanup(
        _teardown(lambda: iam.delete_instance_profile(InstanceProfileName=profile), "NoSuchEntity")
    )
    iam.add_role_to_instance_profile(InstanceProfileName=profile, RoleName=role)
    ctx.on_cleanup(
        _teardown(
            lambda: iam.remove_role_from_instance_profile(
                InstanceProfileName=profile, RoleName=role
            ),
            "NoSuchEntity",
        )
    )

    net = ctx.network()
    offered = {
        o["Location"]
        for o in ec2.describe_instance_type_offerings(
            LocationType="availability-zone",
            Filters=[{"Name": "instance-type", "Values": ["t3.micro"]}],
        )["InstanceTypeOfferings"]
    }
    zones = [z for z in net.availability_zones if z in offered]
    assert zones, f"no zone of the run's network offers t3.micro: {net.availability_zones!r}"
    image = ssm.get_parameter(
        Name="/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
    )["Parameter"]["Value"]

    instance_id = None
    for attempt in range(8):
        try:
            instance_id = ec2.run_instances(
                ImageId=image,
                InstanceType="t3.micro",
                MinCount=1,
                MaxCount=1,
                SubnetId=net.subnets[zones[0]],
                IamInstanceProfile={"Name": profile},
                TagSpecifications=[
                    {"ResourceType": "instance", "Tags": tag},
                    {"ResourceType": "volume", "Tags": tag},
                ],
            )["Instances"][0]["InstanceId"]
            break
        except ClientError as exc:
            # A new instance profile is not usable until IAM propagates it.
            if exc.response["Error"]["Code"] != "InvalidParameterValue" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))

    def _terminate(iid=instance_id) -> None:
        ec2.terminate_instances(InstanceIds=[iid])
        ec2.get_waiter("instance_terminated").wait(
            InstanceIds=[iid], WaiterConfig={"Delay": 2, "MaxAttempts": 25}
        )

    ctx.on_cleanup(_terminate)

    _wait(
        lambda: ssm.describe_instance_information(
            Filters=[{"Key": "InstanceIds", "Values": [instance_id]}]
        )["InstanceInformationList"],
        lambda infos: bool(infos) and infos[0]["PingStatus"] == "Online",
        min(420.0, _wait_budget(ctx, 240)),
        "the node's agent reporting Online",
    )
    return instance_id


def _executions(ssm, association_id: str, filters=None, page_size: int = 50):
    """Every execution of the association, following NextToken; also the page count."""
    rows: list[dict] = []
    pages = 0
    token = None
    for _ in range(20):
        kwargs = {"AssociationId": association_id, "MaxResults": page_size}
        if filters:
            kwargs["Filters"] = filters
        if token:
            kwargs["NextToken"] = token
        page = ssm.describe_association_executions(**kwargs)
        pages += 1
        rows.extend(page["AssociationExecutions"])
        token = page.get("NextToken")
        if not token:
            return rows, pages
    raise AssertionError("DescribeAssociationExecutions kept issuing tokens past 20 pages")


@tags(
    "axis:happy-path",
    "cap:c2",
    "cap:c3",
    "concern:data-plane",
    "dp:api",
    "plane:data",
    "depends:aws-managed-policy:AmazonSSMManagedInstanceCore",
)
def run(ctx) -> None:
    """An association's run at creation and a later StartAssociationsOnce run are each listed
    exactly once by DescribeAssociationExecutions across one-per-page paging, and a CreatedTime
    GREATER_THAN filter between them keeps only the later run.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/APIReference/API_DescribeAssociationExecutions.html
    """
    ssm = ctx.client("ssm")
    node = _managed_node(ctx)

    doc = ctx.unique_name("sim2real-assocdoc-")
    content = {
        "schemaVersion": "2.2",
        "description": "Writes a line to standard output.",
        "mainSteps": [
            {
                "action": "aws:runShellScript",
                "name": "say",
                "inputs": {"runCommand": ["echo association-ran"]},
            }
        ],
    }
    ssm.create_document(
        Name=doc,
        Content=json.dumps(content),
        DocumentType="Command",
        DocumentFormat="JSON",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: ssm.delete_document(Name=doc), "InvalidDocument"))

    association_id = ssm.create_association(
        Name=doc,
        AssociationName=ctx.unique_name("sim2real-assoc-"),
        Targets=[{"Key": "InstanceIds", "Values": [node]}],
    )["AssociationDescription"]["AssociationId"]
    ctx.on_cleanup(
        _teardown(
            lambda: ssm.delete_association(AssociationId=association_id),
            "AssociationDoesNotExist",
        )
    )

    budget = min(240.0, _wait_budget(ctx, 120))
    first, _ = _wait(
        lambda: _executions(ssm, association_id),
        lambda r: len(r[0]) >= 1 and all(e["Status"] in _RUN_DONE for e in r[0]),
        budget,
        "the creation run finishing",
    )
    assert len(first) == 1, f"creating the association produced {len(first)} executions"
    earlier = first[0]

    ssm.start_associations_once(AssociationIds=[association_id])
    rows, _ = _wait(
        lambda: _executions(ssm, association_id),
        lambda r: len(r[0]) >= 2 and all(e["Status"] in _RUN_DONE for e in r[0]),
        budget,
        "the StartAssociationsOnce run finishing",
    )
    assert len(rows) == 2, f"two runs produced {len(rows)} executions: {rows!r}"
    later = next(e for e in rows if e["ExecutionId"] != earlier["ExecutionId"])
    statuses = {e["ExecutionId"]: e["Status"] for e in rows}
    assert sorted(statuses.values()) == ["Success", "Success"], (
        f"the two runs ended {sorted(statuses.values())!r}, expected both 'Success'"
    )
    assert later["CreatedTime"] > earlier["CreatedTime"], "the second run was not created later"
    assert {e["AssociationId"] for e in rows} == {association_id}, "a row named another association"

    paged, pages = _executions(ssm, association_id, page_size=1)
    assert sorted(e["ExecutionId"] for e in paged) == sorted(
        [earlier["ExecutionId"], later["ExecutionId"]]
    ), f"one-per-page paging listed {[e['ExecutionId'] for e in paged]!r}"
    assert pages >= 2, f"two executions at MaxResults=1 came back in {pages} page(s)"

    # The filter takes whole seconds; rounding the earlier run's time up keeps it out of GREATER_THAN.
    created = earlier["CreatedTime"].astimezone(timezone.utc)
    split = created.replace(microsecond=0)
    if created.microsecond:
        split += timedelta(seconds=1)
    stamp = split.strftime("%Y-%m-%dT%H:%M:%SZ")
    newer, _ = _executions(
        ssm,
        association_id,
        [{"Key": "CreatedTime", "Value": stamp, "Type": "GREATER_THAN"}],
    )
    assert [e["ExecutionId"] for e in newer] == [later["ExecutionId"]], (
        f"CreatedTime GREATER_THAN {stamp} listed {[e['ExecutionId'] for e in newer]!r}"
    )
    by_id, _ = _executions(
        ssm,
        association_id,
        [{"Key": "ExecutionId", "Value": earlier["ExecutionId"], "Type": "EQUAL"}],
    )
    assert [e["ExecutionId"] for e in by_id] == [earlier["ExecutionId"]], (
        f"the ExecutionId filter listed {[e['ExecutionId'] for e in by_id]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
