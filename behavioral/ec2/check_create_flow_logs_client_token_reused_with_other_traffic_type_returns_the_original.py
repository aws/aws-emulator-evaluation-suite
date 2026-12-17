"""create-flow-logs-client-token-reused-with-other-traffic-type-returns-the-original."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-flow-logs-client-token-reused-with-other-traffic-type-returns-the-original"
GROUP = "idempotency"
SERVICES = ["ec2"]

_CIDR = "10.74.0.0/24"


def _gone_ok(undo, *codes: str):
    """Wrap a delete so that it returns only on the given not-found codes and raises otherwise."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return call


def _drop_flow_log(ec2, fl: str) -> None:
    try:
        out = ec2.delete_flow_logs(FlowLogIds=[fl])
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidFlowLogId.NotFound":
            raise
        return
    if out.get("Unsuccessful"):
        raise AssertionError(f"flow log {fl} was not deleted: {out['Unsuccessful']!r}")


def _listed(ec2, vpc: str) -> dict[str, str]:
    """Flow log id -> traffic type for every flow log DescribeFlowLogs lists on ``vpc``."""
    found: dict[str, str] = {}
    for page in ec2.get_paginator("describe_flow_logs").paginate(
            Filters=[{"Name": "resource-id", "Values": [vpc]}]):
        for fl in page["FlowLogs"]:
            found[fl["FlowLogId"]] = fl["TrafficType"]
    return found


def _listed_until(ec2, vpc: str, want: dict[str, str]) -> dict[str, str]:
    deadline = time.monotonic() + 120
    while True:
        seen = _listed(ec2, vpc)
        if seen == want:
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"flow logs on the VPC were {seen!r}, expected {want!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A CreateFlowLogs ClientToken already used answers a request with a different TrafficType with
    the original flow log, unchanged, and creates nothing; the same change under a new token does.

    Reference: https://docs.aws.amazon.com/ec2/latest/devguide/ec2-api-idempotency.html
    """
    ec2 = ctx.client("ec2")
    iam = ctx.client("iam")
    logs = ctx.client("logs")

    log_group = ctx.unique_name("sim2real-flmis-lg-")
    logs.create_log_group(logGroupName=log_group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_gone_ok(lambda: logs.delete_log_group(logGroupName=log_group),
                            "ResourceNotFoundException"))
    lg_arn = f"arn:{iam.meta.partition}:logs:{ctx.region}:{ctx.account}:log-group:{log_group}"

    role = ctx.unique_name("sim2real-flmis-role-")
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": "sts:AssumeRole",
            "Principal": {"Service": "vpc-flow-logs.amazonaws.com"},
            "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}}}]}),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_gone_ok(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="write-own-group", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow",
            "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents",
                       "logs:DescribeLogGroups", "logs:DescribeLogStreams"],
            "Resource": [lg_arn, f"{lg_arn}:*"]}]}))
    ctx.on_cleanup(_gone_ok(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="write-own-group"),
        "NoSuchEntity"))

    vpc = ec2.create_vpc(CidrBlock=_CIDR, TagSpecifications=[{
        "ResourceType": "vpc", "Tags": [{"Key": "sim2real", "Value": CHECK}]}])["Vpc"]["VpcId"]
    ctx.on_cleanup(_gone_ok(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))

    def ask(token: str, traffic: str):
        return lambda: ec2.create_flow_logs(
            ClientToken=token, ResourceIds=[vpc], ResourceType="VPC", TrafficType=traffic,
            LogDestinationType="cloud-watch-logs", LogGroupName=log_group,
            DeliverLogsPermissionArn=role_arn,
            TagSpecifications=[{"ResourceType": "vpc-flow-log",
                                "Tags": [{"Key": "sim2real", "Value": CHECK}]}])

    token = ctx.unique_name("sim2real-flmis-")
    made = ask(token, "ALL")()
    for fl in made.get("FlowLogIds") or []:
        ctx.on_cleanup(lambda f=fl: _drop_flow_log(ec2, f))
    assert made.get("Unsuccessful") == [] and len(made.get("FlowLogIds") or []) == 1, (
        f"the ALL flow log was not created cleanly: {made!r}"
    )
    original = made["FlowLogIds"][0]
    assert original.startswith("fl-"), f"the flow log id {original!r} lacks the fl- prefix"

    reused = ask(token, "REJECT")()
    for fl in reused.get("FlowLogIds") or []:
        if fl != original:
            ctx.on_cleanup(lambda f=fl: _drop_flow_log(ec2, f))
    got = (reused.get("ClientToken"), reused.get("FlowLogIds"), reused.get("Unsuccessful"))
    assert got == (token, [original], []), (
        f"reusing the token with TrafficType REJECT answered {got!r}, expected the original flow log"
    )
    _listed_until(ec2, vpc, {original: "ALL"})

    fresh = ask(ctx.unique_name("sim2real-flmis-"), "REJECT")()
    for fl in fresh.get("FlowLogIds") or []:
        ctx.on_cleanup(lambda f=fl: _drop_flow_log(ec2, f))
    assert fresh.get("Unsuccessful") == [] and len(fresh.get("FlowLogIds") or []) == 1, (
        f"a REJECT flow log under a new token was not created cleanly: {fresh!r}"
    )
    second = fresh["FlowLogIds"][0]
    assert re.fullmatch(r"fl-[0-9a-f]{8,17}", second), f"the new flow log id {second!r} is malformed"
    assert second != original, f"the new token returned the original flow log {original!r}"
    _listed_until(ec2, vpc, {original: "ALL", second: "REJECT"})


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
