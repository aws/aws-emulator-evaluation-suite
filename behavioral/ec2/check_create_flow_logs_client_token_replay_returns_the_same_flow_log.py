"""create-flow-logs-client-token-replay-returns-the-same-flow-log."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-flow-logs-client-token-replay-returns-the-same-flow-log"
GROUP = "idempotency"
SERVICES = ["ec2"]

_VPC_CIDR = "10.73.0.0/24"
_FLOW_LOG_ID = re.compile(r"fl-[0-9a-f]{8,17}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _make_vpc(ctx, ec2, label: str) -> str:
    vpc = ec2.create_vpc(
        CidrBlock=_VPC_CIDR,
        TagSpecifications=[{"ResourceType": "vpc", "Tags": [
            {"Key": "Name", "Value": label}, {"Key": "sim2real", "Value": CHECK}]}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda v=vpc: ec2.delete_vpc(VpcId=v), "InvalidVpcID.NotFound"))
    return vpc


def _make_delivery_role(ctx, iam, log_group_arn: str) -> str:
    """A role the flow logs service assumes to write into this check's own log group."""
    name = ctx.unique_name("sim2real-fltok-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "vpc-flow-logs.amazonaws.com"},
        "Action": "sts:AssumeRole",
        "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}}}]}
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    policy = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents",
                   "logs:DescribeLogGroups", "logs:DescribeLogStreams"],
        "Resource": [log_group_arn, f"{log_group_arn}:*"]}]}
    iam.put_role_policy(RoleName=name, PolicyName="deliver", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="deliver"), "NoSuchEntity"))
    return arn


def _create(ec2, request: dict) -> dict:
    """CreateFlowLogs, retried while a freshly made role is not yet passable."""
    for attempt in range(8):
        try:
            return ec2.create_flow_logs(**request)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameter" or attempt == 7:
                raise
        time.sleep(min(2 ** attempt, 10))
    raise AssertionError("unreachable")


def _flow_logs_on(ec2, vpc: str) -> list[dict]:
    pages = ec2.get_paginator("describe_flow_logs").paginate(
        Filters=[{"Name": "resource-id", "Values": [vpc]}])
    return [f for page in pages for f in page["FlowLogs"]]


def _delete_flow_log(ec2, flow_log_id: str) -> None:
    try:
        resp = ec2.delete_flow_logs(FlowLogIds=[flow_log_id])
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidFlowLogId.NotFound":
            return
        raise
    failures = [u for u in resp.get("Unsuccessful", [])
                if u["Error"]["Code"] != "InvalidFlowLogId.NotFound"]
    if failures:
        raise AssertionError(f"deleting flow log {flow_log_id} failed: {failures!r}")


@tags("axis:happy-path", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Repeating CreateFlowLogs with the same ClientToken and parameters succeeds again with the
    same flow log id and token, and the VPC still carries exactly one flow log.

    Reference: https://docs.aws.amazon.com/ec2/latest/devguide/ec2-api-idempotency.html
    """
    ec2 = ctx.client("ec2")
    iam = ctx.client("iam")
    logs = ctx.client("logs")

    group = ctx.unique_name("sim2real-fltok-lg-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: logs.delete_log_group(logGroupName=group),
                             "ResourceNotFoundException"))
    group_arn = f"arn:{iam.meta.partition}:logs:{ctx.region}:{ctx.account}:log-group:{group}"
    role_arn = _make_delivery_role(ctx, iam, group_arn)
    vpc = _make_vpc(ctx, ec2, ctx.unique_name("sim2real-fltok-vpc-"))

    token = ctx.unique_name("sim2real-fltok-")
    request = {
        "ClientToken": token,
        "ResourceIds": [vpc],
        "ResourceType": "VPC",
        "TrafficType": "ALL",
        "LogDestinationType": "cloud-watch-logs",
        "LogGroupName": group,
        "DeliverLogsPermissionArn": role_arn,
        "TagSpecifications": [{"ResourceType": "vpc-flow-log",
                               "Tags": [{"Key": "sim2real", "Value": CHECK}]}],
    }
    first = _create(ec2, request)
    ids = first.get("FlowLogIds") or []
    for fl in ids:
        ctx.on_cleanup(lambda f=fl: _delete_flow_log(ec2, f))
    assert first.get("Unsuccessful") == [], f"the first create reported {first.get('Unsuccessful')!r}"
    assert len(ids) == 1 and _FLOW_LOG_ID.fullmatch(ids[0]), f"the first create returned {ids!r}"
    assert first.get("ClientToken") == token, (
        f"the first create echoed ClientToken {first.get('ClientToken')!r}, expected {token!r}"
    )

    replay = ec2.create_flow_logs(**request)
    for fl in replay.get("FlowLogIds") or []:
        if fl not in ids:
            ctx.on_cleanup(lambda f=fl: _delete_flow_log(ec2, f))
    assert replay.get("Unsuccessful") == [], f"the replay reported {replay.get('Unsuccessful')!r}"
    assert replay.get("FlowLogIds") == ids, (
        f"the replay returned FlowLogIds {replay.get('FlowLogIds')!r}, expected the original {ids!r}"
    )
    assert replay.get("ClientToken") == token, (
        f"the replay echoed ClientToken {replay.get('ClientToken')!r}, expected {token!r}"
    )

    deadline = time.monotonic() + 120
    while True:
        on_vpc = _flow_logs_on(ec2, vpc)
        if on_vpc:
            break
        if time.monotonic() > deadline:
            raise AssertionError("DescribeFlowLogs never listed a flow log on the VPC within 120 s")
        time.sleep(2)
    assert [f["FlowLogId"] for f in on_vpc] == ids, (
        f"the VPC carries flow logs {[f['FlowLogId'] for f in on_vpc]!r}, expected only {ids!r}"
    )
    described = on_vpc[0]
    shown = (described["LogGroupName"], described["TrafficType"],
             described["DeliverLogsPermissionArn"])
    assert shown == (group, "ALL", role_arn), f"the flow log was described as {described!r}"

    dropped = ec2.delete_flow_logs(FlowLogIds=ids)
    assert dropped.get("Unsuccessful") == [], f"deleting the flow log reported {dropped!r}"
    deadline = time.monotonic() + 120
    while True:
        remaining = _flow_logs_on(ec2, vpc)
        if not remaining:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"the deleted flow log was still listed after 120 s: {remaining!r}")
        time.sleep(2)

    try:
        again = ec2.delete_flow_logs(FlowLogIds=ids)
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    else:
        raise AssertionError(f"deleting the deleted flow log again succeeded: {again!r}")
    want = ("InvalidFlowLogId.NotFound",
            f"These flow log ids in the input list are not found: [TotalCount: 1] {ids[0]}")
    assert got == want, f"a second delete was answered {got!r}, expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
