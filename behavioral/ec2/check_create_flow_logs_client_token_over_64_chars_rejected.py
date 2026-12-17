"""create-flow-logs-client-token-over-64-chars-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-flow-logs-client-token-over-64-chars-rejected"
GROUP = "idempotency"
SERVICES = ["ec2"]

_TOKEN_MAX = 64


def _quiet_if_missing(fn, *missing: str):
    """Cleanup callable: run ``fn``; a ``missing`` error code means already gone, anything else raises."""

    def go() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in missing:
                return
            raise

    return go


def _flow_log_ids(ec2, vpc: str) -> set[str]:
    ids: set[str] = set()
    for page in ec2.get_paginator("describe_flow_logs").paginate(
            Filters=[{"Name": "resource-id", "Values": [vpc]}]):
        ids.update(f["FlowLogId"] for f in page["FlowLogs"])
    return ids


def _remove(ec2, flow_log_id: str) -> None:
    try:
        answer = ec2.delete_flow_logs(FlowLogIds=[flow_log_id])
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidFlowLogId.NotFound":
            return
        raise
    if answer.get("Unsuccessful"):
        raise AssertionError(f"could not delete {flow_log_id}: {answer['Unsuccessful']!r}")


def _token(ctx, length: int) -> str:
    """A run-unique ASCII client token of exactly ``length`` characters."""
    base = ctx.unique_name("sim2real-fl64-")
    return (base + "x" * length)[:length]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateFlowLogs accepts a ClientToken of 64 ASCII characters and refuses one of 65 with its
    validation error naming it, creating no flow log for the refused request.

    Reference: https://docs.aws.amazon.com/ec2/latest/devguide/ec2-api-idempotency.html
    """
    ec2 = ctx.client("ec2")
    iam = ctx.client("iam")
    logs = ctx.client("logs")

    lg = ctx.unique_name("sim2real-fl64-lg-")
    logs.create_log_group(logGroupName=lg, tags={"sim2real": CHECK})
    ctx.on_cleanup(_quiet_if_missing(lambda: logs.delete_log_group(logGroupName=lg),
                                     "ResourceNotFoundException"))
    lg_arn = f"arn:{iam.meta.partition}:logs:{ctx.region}:{ctx.account}:log-group:{lg}"

    role_name = ctx.unique_name("sim2real-fl64-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "vpc-flow-logs.amazonaws.com"},
        "Action": "sts:AssumeRole",
        "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}}}]}
    role_arn = iam.create_role(RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_quiet_if_missing(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    grant = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents",
                   "logs:DescribeLogGroups", "logs:DescribeLogStreams"],
        "Resource": [lg_arn, f"{lg_arn}:*"]}]}
    iam.put_role_policy(RoleName=role_name, PolicyName="flow-delivery",
                        PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_quiet_if_missing(
        lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="flow-delivery"),
        "NoSuchEntity"))

    vpc = ec2.create_vpc(CidrBlock="10.75.0.0/24", TagSpecifications=[{
        "ResourceType": "vpc", "Tags": [{"Key": "sim2real", "Value": CHECK}]}])["Vpc"]["VpcId"]
    ctx.on_cleanup(_quiet_if_missing(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))

    def create(client_token: str, traffic: str) -> dict:
        return ec2.create_flow_logs(
            ClientToken=client_token, ResourceIds=[vpc], ResourceType="VPC",
            TrafficType=traffic, LogDestinationType="cloud-watch-logs", LogGroupName=lg,
            DeliverLogsPermissionArn=role_arn,
            TagSpecifications=[{"ResourceType": "vpc-flow-log",
                                "Tags": [{"Key": "sim2real", "Value": CHECK}]}])

    at_limit = _token(ctx, _TOKEN_MAX)
    ok = create(at_limit, "ALL")
    for fl in ok.get("FlowLogIds") or []:
        ctx.on_cleanup(lambda f=fl: _remove(ec2, f))
    assert (ok.get("ClientToken"), ok.get("Unsuccessful"), len(ok.get("FlowLogIds") or [])) == (
        at_limit, [], 1), f"a {_TOKEN_MAX}-character token was not accepted cleanly: {ok!r}"
    accepted = ok["FlowLogIds"][0]
    assert accepted.startswith("fl-"), f"flow log id {accepted!r} lacks the fl- prefix"

    over = _token(ctx, _TOKEN_MAX + 1)
    try:
        leaked = create(over, "REJECT")
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    else:
        for fl in leaked.get("FlowLogIds") or []:
            ctx.on_cleanup(lambda f=fl: _remove(ec2, f))
        raise AssertionError(f"a {_TOKEN_MAX + 1}-character token was accepted: {leaked!r}")
    want = ("InvalidParameterValue",
            f"1 validation error detected: Value '{over}' at 'clientToken' has an invalid format")
    assert got == want, f"a {_TOKEN_MAX + 1}-character token was refused {got!r}, expected {want!r}"

    deadline = time.monotonic() + 120
    while True:
        on_vpc = _flow_log_ids(ec2, vpc)
        if on_vpc == {accepted}:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"the VPC lists flow logs {sorted(on_vpc)!r}, expected only {accepted!r}")
        time.sleep(2)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
