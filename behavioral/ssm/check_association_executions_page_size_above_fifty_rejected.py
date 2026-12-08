"""association-executions-page-size-above-fifty-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "association-executions-page-size-above-fifty-rejected"
GROUP = "pagination"
SERVICES = ["ssm"]

_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
_INSTANCE_ID = re.compile(r"^i-[0-9a-f]{8,17}$")
_OWN_TAG = [{"Key": "sim2real", "Value": CHECK}]
_NODE_POLICY = "arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore"
_FINISHED = {"Success", "Failed", "TimedOut", "Cancelled", "Skipped"}


def _teardown(undo, *not_found: str):
    """Run ``undo()`` at cleanup; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The code and message ``fn`` is refused with; a success raises, quoting what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call returned {result!r}")


def _poll(ctx, read, done, cap_s: float, what: str):
    """Read until ``done(value)``, every 2 s, within ``cap_s`` and the time the run has left."""
    left = ctx.time_left()
    budget = cap_s if left is None else max(min(cap_s, left - 120.0), 30.0)
    deadline = time.monotonic() + budget
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not seen within {budget:.0f}s; last read {value!r}")
        time.sleep(2)


def _all_runs(ssm, association_id: str) -> list[dict]:
    """Every listed run of one association at the largest page size, following NextToken."""
    rows: list[dict] = []
    kwargs = {"AssociationId": association_id, "MaxResults": 50}
    for _ in range(10):
        page = ssm.describe_association_executions(**kwargs)
        rows.extend(page["AssociationExecutions"])
        if not page.get("NextToken"):
            return rows
        kwargs["NextToken"] = page["NextToken"]
    raise AssertionError("the execution history kept issuing tokens past 10 pages")


def _finished_runs(ctx, ssm, association_id: str, count: int) -> list[dict]:
    """The association's runs once ``count`` of them are listed and every one has finished."""
    return _poll(
        ctx,
        lambda: _all_runs(ssm, association_id),
        lambda rows: len(rows) >= count and all(r.get("Status") in _FINISHED for r in rows),
        300.0,
        f"{count} finished runs",
    )


def _launch_node(ctx) -> str:
    """One t3.micro whose agent registers with Systems Manager; terminated at cleanup."""
    iam, ec2, ssm = ctx.client("iam"), ctx.client("ec2"), ctx.client("ssm")
    role = ctx.unique_name("sim2real-pgnode-")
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
    iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust), Tags=_OWN_TAG)
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.attach_role_policy(RoleName=role, PolicyArn=_NODE_POLICY)
    ctx.on_cleanup(
        _teardown(
            lambda: iam.detach_role_policy(RoleName=role, PolicyArn=_NODE_POLICY),
            "NoSuchEntity",
        )
    )
    iam.create_instance_profile(InstanceProfileName=role, Tags=_OWN_TAG)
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

    net = ctx.network()
    offered = {
        o["Location"]
        for o in ec2.describe_instance_type_offerings(
            LocationType="availability-zone",
            Filters=[{"Name": "instance-type", "Values": ["t3.micro"]}],
        )["InstanceTypeOfferings"]
    }
    zones = sorted(z for z in net.availability_zones if z in offered)
    assert zones, f"no zone of {net.availability_zones!r} offers t3.micro"
    ami = ssm.get_parameter(
        Name="/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
    )["Parameter"]["Value"]

    node = None
    for attempt in range(8):
        try:
            node = ec2.run_instances(
                ImageId=ami,
                InstanceType="t3.micro",
                MinCount=1,
                MaxCount=1,
                SubnetId=net.subnets[zones[0]],
                IamInstanceProfile={"Name": role},
                TagSpecifications=[
                    {"ResourceType": "instance", "Tags": _OWN_TAG},
                    {"ResourceType": "volume", "Tags": _OWN_TAG},
                ],
            )["Instances"][0]["InstanceId"]
            break
        except ClientError as exc:
            # The new instance profile is refused until IAM has propagated it.
            if exc.response["Error"]["Code"] != "InvalidParameterValue" or attempt == 7:
                raise
            time.sleep(min(2**attempt, 15))

    def _terminate(iid=node) -> None:
        ec2.terminate_instances(InstanceIds=[iid])
        ec2.get_waiter("instance_terminated").wait(
            InstanceIds=[iid], WaiterConfig={"Delay": 2, "MaxAttempts": 25}
        )

    ctx.on_cleanup(_terminate)
    assert _INSTANCE_ID.match(node), f"instance id has shape {node!r}"

    _poll(
        ctx,
        lambda: ssm.describe_instance_information(
            Filters=[{"Key": "InstanceIds", "Values": [node]}]
        )["InstanceInformationList"],
        lambda infos: bool(infos) and infos[0].get("PingStatus") == "Online",
        480.0,
        "the node reporting Online",
    )
    return node


def _associate(ctx, ssm, doc: str, node: str) -> str:
    """An association of ``doc`` with the node; creating it runs the document once."""
    association_id = ssm.create_association(
        Name=doc,
        AssociationName=ctx.unique_name("sim2real-pgassoc-"),
        Targets=[{"Key": "InstanceIds", "Values": [node]}],
        Tags=_OWN_TAG,
    )["AssociationDescription"]["AssociationId"]
    ctx.on_cleanup(
        _teardown(
            lambda a=association_id: ssm.delete_association(AssociationId=a),
            "AssociationDoesNotExist",
        )
    )
    assert _UUID.match(association_id), f"association id has shape {association_id!r}"
    return association_id


@tags(
    "axis:rejection",
    "cap:c2",
    "concern:negative-classes",
    "concern:data-plane",
    "dp:api",
    "plane:data",
    "depends:aws-managed-policy:AmazonSSMManagedInstanceCore",
)
def run(ctx) -> None:
    """A page size above 50 is refused without touching the history, while 50 lists both runs on
    one page and one-per-page paging lists each run once with no token on the last page.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/APIReference/API_DescribeAssociationExecutions.html
    """
    ssm = ctx.client("ssm")
    node = _launch_node(ctx)

    doc = ctx.unique_name("sim2real-pgdoc-")
    content = {
        "schemaVersion": "2.2",
        "description": "Prints one line.",
        "mainSteps": [
            {
                "action": "aws:runShellScript",
                "name": "printline",
                "inputs": {"runCommand": ["echo paged"]},
            }
        ],
    }
    ssm.create_document(
        Name=doc,
        Content=json.dumps(content),
        DocumentType="Command",
        DocumentFormat="JSON",
        Tags=_OWN_TAG,
    )
    ctx.on_cleanup(_teardown(lambda: ssm.delete_document(Name=doc), "InvalidDocument"))

    first = _associate(ctx, ssm, doc, node)
    _finished_runs(ctx, ssm, first, 1)
    ssm.start_associations_once(AssociationIds=[first])
    every = _finished_runs(ctx, ssm, first, 2)
    ids = [r["ExecutionId"] for r in every]
    assert len(ids) == 2 and len(set(ids)) == 2, f"two runs listed as {ids!r}"
    assert all(_UUID.match(i) for i in ids), f"execution ids have shapes {ids!r}"

    head = ssm.describe_association_executions(AssociationId=first, MaxResults=1)
    head_ids = [r["ExecutionId"] for r in head["AssociationExecutions"]]
    token = head.get("NextToken")
    assert len(head_ids) == 1 and token, (
        f"a first page of 1 of 2 runs listed {head_ids!r} with a token {bool(token)!r}"
    )
    tail = ssm.describe_association_executions(AssociationId=first, MaxResults=1, NextToken=token)
    tail_ids = [r["ExecutionId"] for r in tail["AssociationExecutions"]]
    assert not tail.get("NextToken"), f"the last page still carried a token: {tail_ids!r}"
    assert sorted(head_ids + tail_ids) == sorted(ids), (
        f"pages {head_ids!r} + {tail_ids!r} do not list each of {sorted(ids)!r} once"
    )

    code, message = _refusal(
        lambda: ssm.describe_association_executions(AssociationId=first, MaxResults=51)
    )
    expected = (
        "1 validation error detected: Value '51' at 'maxResults' failed to satisfy "
        "constraint: Member must have value less than or equal to 50"
    )
    assert (code, message) == ("ValidationException", expected), (
        f"a page size of 51 got {code!r} {message!r}"
    )
    assert sorted(r["ExecutionId"] for r in _all_runs(ssm, first)) == sorted(ids), (
        "the history changed after the refused page size"
    )

    # The largest legal page size holds the whole history and issues no token.
    whole = ssm.describe_association_executions(AssociationId=first, MaxResults=50)
    assert sorted(r["ExecutionId"] for r in whole["AssociationExecutions"]) == sorted(ids), (
        f"a page size of 50 listed {whole['AssociationExecutions']!r}"
    )
    assert not whole.get("NextToken"), "a page size of 50 over two runs still issued a token"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
