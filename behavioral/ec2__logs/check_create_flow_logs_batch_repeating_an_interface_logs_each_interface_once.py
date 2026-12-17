"""create-flow-logs-batch-repeating-an-interface-logs-each-interface-once."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-flow-logs-batch-repeating-an-interface-logs-each-interface-once"
GROUP = "flow-log-batch-result"
SERVICES = ["ec2", "logs"]

_LABEL = [{"Key": "sim2real", "Value": CHECK}]


def _undo(fn, *gone: str):
    """Cleanup calling ``fn``; only the resource's own not-found ``gone`` codes are swallowed."""

    def call() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return call


def _publisher_role(ctx, iam, group_arn: str) -> str:
    """A role VPC Flow Logs may assume that writes streams into one log group."""
    name = ctx.unique_name("sim2real-xsvc-flpub-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "vpc-flow-logs.amazonaws.com"},
        "Action": "sts:AssumeRole",
        "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
    }]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=_LABEL)["Role"]["Arn"]
    ctx.on_cleanup(_undo(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    grant = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Action": ["logs:CreateLogStream", "logs:PutLogEvents", "logs:DescribeLogStreams"],
        "Resource": [group_arn, f"{group_arn}:*"],
    }]}
    iam.put_role_policy(RoleName=name, PolicyName="publish", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_undo(lambda: iam.delete_role_policy(RoleName=name, PolicyName="publish"),
                         "NoSuchEntity"))
    return arn


def _new_eni(ctx, ec2, subnet: str) -> str:
    eni = ec2.create_network_interface(
        SubnetId=subnet, Description="sim2real flow log subject",
        TagSpecifications=[{"ResourceType": "network-interface", "Tags": _LABEL}],
    )["NetworkInterface"]["NetworkInterfaceId"]
    ctx.on_cleanup(_undo(lambda: ec2.delete_network_interface(NetworkInterfaceId=eni),
                         "InvalidNetworkInterfaceID.NotFound"))
    return eni


def _create(ec2, **request) -> dict:
    """CreateFlowLogs, retried while a just-created role is refused as not yet assumable."""
    for attempt in range(10):
        try:
            return ec2.create_flow_logs(**request)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameter" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    raise AssertionError("unreachable")


def _poll(read, want, what: str, budget_s: float = 60.0):
    """Re-read until ``read()`` equals ``want``; fail quoting the last value once the budget is spent."""
    stop = time.monotonic() + budget_s
    while True:
        got = read()
        if got == want:
            return got
        if time.monotonic() > stop:
            raise AssertionError(f"{what}: read {got!r}, expected {want!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A CloudWatch Logs flow-log batch that names one interface twice returns one FlowLogId per
    distinct interface with an empty Unsuccessful, and each id logs its own interface to the group.
    """
    ec2 = ctx.client("ec2")
    logs = ctx.client("logs")
    iam = ctx.client("iam")
    subnet = ctx.network().subnet_ids[0]

    group = ctx.unique_name("/sim2real-xsvc/fl-batch-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_undo(lambda: logs.delete_log_group(logGroupName=group),
                         "ResourceNotFoundException"))
    group_arn = f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:{group}"
    role = _publisher_role(ctx, iam, group_arn)

    first, second = _new_eni(ctx, ec2, subnet), _new_eni(ctx, ec2, subnet)
    answer = _create(
        ec2, ResourceIds=[first, second, first], ResourceType="NetworkInterface",
        TrafficType="ACCEPT", LogDestinationType="cloud-watch-logs", LogGroupName=group,
        DeliverLogsPermissionArn=role,
        TagSpecifications=[{"ResourceType": "vpc-flow-log", "Tags": _LABEL}],
    )
    made = list(answer.get("FlowLogIds") or [])
    for fl in made:
        ctx.on_cleanup(_undo(lambda f=fl: ec2.delete_flow_logs(FlowLogIds=[f]),
                             "InvalidFlowLogId.NotFound"))

    assert answer.get("Unsuccessful") == [], (
        f"Unsuccessful reported {answer.get('Unsuccessful')!r} for a batch whose only flaw is a repeat"
    )
    assert len(made) == 2 and len(set(made)) == 2, (
        f"a batch of 2 distinct interfaces (3 ids) returned {len(made)} flow log id(s), "
        f"{len(set(made))} distinct"
    )
    assert all(re.fullmatch(r"fl-[0-9a-f]+", f) for f in made), (
        f"flow log ids are not shaped fl-<hex>: lengths {[len(f) for f in made]!r}"
    )

    def by_id():
        rows = ec2.describe_flow_logs(FlowLogIds=made)["FlowLogs"]
        return sorted((r["FlowLogId"] in made, r["ResourceId"], r["LogDestinationType"],
                       r.get("LogGroupName"), r.get("DeliverLogsPermissionArn"), r["TrafficType"])
                      for r in rows)

    expect = sorted((True, eni, "cloud-watch-logs", group, role, "ACCEPT")
                    for eni in (first, second))
    _poll(by_id, expect, "the returned ids do not resolve one-to-one to the two interfaces")

    def in_group():
        pages = ec2.get_paginator("describe_flow_logs").paginate(
            Filters=[{"Name": "log-group-name", "Values": [group]}])
        return sorted(r["FlowLogId"] for p in pages for r in p["FlowLogs"])

    _poll(in_group, sorted(made), "the log group's flow logs differ from the ids CreateFlowLogs returned")

    for eni in (first, second):
        _poll(lambda e=eni: len(ec2.describe_flow_logs(
            Filters=[{"Name": "resource-id", "Values": [e]}])["FlowLogs"]), 1,
            "an interface named in the batch is not logged exactly once")

    ec2.delete_flow_logs(FlowLogIds=made)
    _poll(in_group, [], "the log group still lists flow logs after DeleteFlowLogs")
    kept = logs.describe_log_groups(logGroupNamePrefix=group)["logGroups"]
    assert [g["logGroupName"] for g in kept] == [group], (
        f"deleting the flow logs changed the destination log group listing: {len(kept)} group(s)"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
