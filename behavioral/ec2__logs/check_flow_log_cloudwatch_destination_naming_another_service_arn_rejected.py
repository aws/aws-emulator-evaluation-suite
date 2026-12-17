"""flow-log-cloudwatch-destination-naming-another-service-arn-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "flow-log-cloudwatch-destination-naming-another-service-arn-rejected"
GROUP = "flow-log-destination"
SERVICES = ["ec2", "logs"]

_LABEL = "flow-log-destination-arn"


def _teardown(undo, *not_found: str):
    """Run ``undo()``; only the resource's own not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple:
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises instead."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the request was expected to be refused but succeeded: {got!r}")


def _tagged(kind: str, ctx) -> list:
    return [{"ResourceType": kind, "Tags": [
        {"Key": "Name", "Value": ctx.unique_name("sim2real-xsvc-fl-dst-")},
        {"Key": "sim2real", "Value": _LABEL}]}]


def _logged_by(ec2, vpc: str) -> list:
    pages = ec2.get_paginator("describe_flow_logs").paginate(
        Filters=[{"Name": "resource-id", "Values": [vpc]}])
    return [f for page in pages for f in page["FlowLogs"]]


def _create(ctx, ec2, vpc: str, destination: str, role_arn: str) -> dict:
    """CreateFlowLogs naming the destination by ARN; retried (bounded) while the role propagates."""
    for attempt in range(10):
        out = ec2.create_flow_logs(
            ResourceIds=[vpc], ResourceType="VPC", TrafficType="REJECT",
            LogDestinationType="cloud-watch-logs", LogDestination=destination,
            DeliverLogsPermissionArn=role_arn, TagSpecifications=_tagged("vpc-flow-log", ctx))
        for fid in out.get("FlowLogIds", []):
            ctx.on_cleanup(_teardown(lambda fid=fid: ec2.delete_flow_logs(FlowLogIds=[fid]),
                                     "InvalidFlowLogId.NotFound"))
        failed = out.get("Unsuccessful", [])
        text = " ".join(u.get("Error", {}).get("Message", "") for u in failed)
        if not failed or "assume" not in text.lower() or attempt == 9:
            return out
        time.sleep(min(2 ** attempt, 20))  # the new role's trust is not yet visible
    raise AssertionError("CreateFlowLogs never accepted the delivery role")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """A cloud-watch-logs flow log takes its destination as a log group ARN: the group's own ARN
    is accepted and resolved to that group, while an ARN of another service is refused and no
    flow log is created.
    """
    ec2 = ctx.client("ec2")
    logs = ctx.client("logs")
    iam = ctx.client("iam")

    group = ctx.unique_name("/sim2real/xsvc/flow-log-dst/")
    logs.create_log_group(logGroupName=group, tags={"sim2real": _LABEL})
    ctx.on_cleanup(_teardown(lambda: logs.delete_log_group(logGroupName=group),
                             "ResourceNotFoundException"))
    listed = [g for g in logs.describe_log_groups(logGroupNamePrefix=group)["logGroups"]
              if g["logGroupName"] == group]
    assert len(listed) == 1, f"the new log group is listed {len(listed)} time(s)"
    group_arn = listed[0]["arn"].removesuffix(":*")
    assert re.fullmatch(
        rf"arn:[^:]+:logs:{re.escape(ctx.region)}:{ctx.account}:log-group:{re.escape(group)}",
        group_arn), f"log group ARN has an unexpected form: {group_arn!r}"
    partition = group_arn.split(":")[1]

    role = ctx.unique_name("sim2real-xsvc-fl-dst-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "vpc-flow-logs.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": _LABEL}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="publish", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": ["logs:CreateLogStream", "logs:PutLogEvents"],
            "Resource": [group_arn, f"{group_arn}:*"]}]}))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="publish"),
                             "NoSuchEntity"))

    vpc = ec2.create_vpc(CidrBlock="10.73.0.0/16", TagSpecifications=_tagged("vpc", ctx))["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))

    foreign = f"arn:{partition}:sqs:{ctx.region}:{ctx.account}:{ctx.unique_name('sim2real-fl-dst-')}"
    code, message = _refusal(lambda: _create(ctx, ec2, vpc, foreign, role_arn))
    expected = (
        "InvalidParameterValue",
        f"1 validation error detected: Value '{foreign}' at 'logDestination' has an invalid format",
    )
    assert (code, message) == expected, (
        f"a cloud-watch-logs destination naming an SQS ARN gave {(code, message)!r}")
    stray = _logged_by(ec2, vpc)
    assert stray == [], f"the refused request still left flow log(s) on the VPC: {stray!r}"

    out = _create(ctx, ec2, vpc, group_arn, role_arn)
    assert not out.get("Unsuccessful") and len(out.get("FlowLogIds", [])) == 1, (
        f"the log group's own ARN was not accepted as the destination: {out!r}")
    fid = out["FlowLogIds"][0]
    assert re.fullmatch(r"fl-[0-9a-f]+", fid), f"flow log id has an unexpected form: {fid!r}"
    found = _logged_by(ec2, vpc)
    assert [f["FlowLogId"] for f in found] == [fid], (
        f"the VPC lists flow logs {[f['FlowLogId'] for f in found]!r}, expected only the accepted one")
    assert found[0]["LogGroupName"] == group, (
        f"the flow log resolved its destination to group {found[0].get('LogGroupName')!r}")
    assert found[0]["LogDestinationType"] == "cloud-watch-logs", (
        f"the flow log reports destination type {found[0].get('LogDestinationType')!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
