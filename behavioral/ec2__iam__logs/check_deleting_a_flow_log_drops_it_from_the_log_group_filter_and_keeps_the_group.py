"""deleting-a-flow-log-drops-it-from-the-log-group-filter-and-keeps-the-group."""

from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "deleting-a-flow-log-drops-it-from-the-log-group-filter-and-keeps-the-group"
GROUP = "flow-log-query"
SERVICES = ['ec2', 'iam', 'logs']


@tags("axis:happy-path", "concern:representation", "plane:control")
def run(ctx) -> None:
    """With two VPCs' flow logs writing to one log group, deleting one drops only it from the
    log-group-name filter, and the group itself survives with its retention: the delete orphans it.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_DescribeFlowLogs.html
    """
    ec2 = ctx.client("ec2")
    logs = ctx.client("logs")
    vpc_a = _vpc(ctx, "10.2.0.0/16")
    vpc_b = _vpc(ctx, "10.3.0.0/16")
    role = _delivery_role(ctx)
    group = _log_group(ctx, ctx.unique_name("sim2real-fl-VpcFlowLogLogGroup-"), retention_days=731)
    fl_a = _cwl_flow_log(ctx, vpc_a, group, role)
    fl_b = _cwl_flow_log(ctx, vpc_b, group, role)

    by_group = [{"Name": "log-group-name", "Values": [group]}]
    both = _flow_log_ids(ctx, by_group)
    assert both == sorted([fl_a, fl_b]), (
        f"log-group-name={group} returned {both!r}, expected both flow logs {sorted([fl_a, fl_b])!r}"
    )

    resp = ec2.delete_flow_logs(FlowLogIds=[fl_a])
    assert resp.get("Unsuccessful") == [], f"DeleteFlowLogs reported {resp.get('Unsuccessful')!r}"
    gone = ec2.describe_flow_logs(FlowLogIds=[fl_a])["FlowLogs"]
    assert gone == [], f"the deleted flow log still describes: {[f['FlowLogId'] for f in gone]!r}"
    left = _flow_log_ids(ctx, by_group)
    assert left == [fl_b], f"after deleting one, log-group-name={group} returned {left!r}, expected [{fl_b!r}]"
    on_a = _flow_log_ids(ctx, [{"Name": "resource-id", "Values": [vpc_a]}])
    assert on_a == [], f"the VPC whose flow log was deleted still lists {on_a!r}"

    resp = ec2.delete_flow_logs(FlowLogIds=[fl_b])
    assert resp.get("Unsuccessful") == [], f"DeleteFlowLogs reported {resp.get('Unsuccessful')!r}"
    none = _flow_log_ids(ctx, by_group)
    assert none == [], f"with both flow logs deleted, log-group-name={group} still returned {none!r}"
    kept = [g for g in logs.describe_log_groups(logGroupNamePrefix=group)["logGroups"]
            if g["logGroupName"] == group]
    assert [g.get("retentionInDays") for g in kept] == [731], (
        f"deleting the flow logs must leave the log group and its 731-day retention in place; "
        f"DescribeLogGroups returned {[(g['logGroupName'], g.get('retentionInDays')) for g in kept]!r}"
    )


def _vpc(ctx, cidr: str) -> str:
    """A fresh VPC; its delete is registered FIRST so it pops after every flow log on it."""
    ec2 = ctx.client("ec2")
    vpc = ec2.create_vpc(
        CidrBlock=cidr,
        TagSpecifications=[{"ResourceType": "vpc",
                            "Tags": [{"Key": "Name", "Value": ctx.unique_name("sim2real-fl-vpc-")}]}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: ec2.delete_vpc(VpcId=vpc))
    return vpc


def _create_flow_logs(ctx, **kwargs) -> dict:
    """CreateFlowLogs, with a delete registered for every id it returns; deleting the VPC does not delete them."""
    ec2 = ctx.client("ec2")
    resp = ec2.create_flow_logs(**kwargs)
    for fl in resp.get("FlowLogIds") or []:
        ctx.on_cleanup(lambda fl=fl: _delete_flow_log_if_present(ec2, fl))
    return resp


def _delete_flow_log_if_present(ec2, fl: str) -> None:
    """Teardown for one flow log: a no-op when the body already deleted it, otherwise a delete that raises."""
    if not ec2.describe_flow_logs(FlowLogIds=[fl])["FlowLogs"]:
        return
    resp = ec2.delete_flow_logs(FlowLogIds=[fl])
    if resp.get("Unsuccessful"):
        raise AssertionError(f"DeleteFlowLogs({fl}) reported {resp['Unsuccessful']!r}")


def _flow_log_ids(ctx, filters: list[dict]) -> list[str]:
    """Sorted ids DescribeFlowLogs returns for `filters`, every page followed."""
    ids: list[str] = []
    for page in ctx.client("ec2").get_paginator("describe_flow_logs").paginate(Filters=filters):
        ids.extend(f["FlowLogId"] for f in page.get("FlowLogs") or [])
    return sorted(ids)


def _log_group(ctx, name: str, retention_days: int | None = None) -> str:
    """A log group named `name` (optionally with retention), deleted on cleanup."""
    logs = ctx.client("logs")
    logs.create_log_group(logGroupName=name)
    ctx.on_cleanup(lambda: logs.delete_log_group(logGroupName=name))
    if retention_days is not None:
        logs.put_retention_policy(logGroupName=name, retentionInDays=retention_days)
    return name


def _delivery_role(ctx) -> str:
    """An IAM role the flow-logs service may assume to write to CloudWatch Logs; returns its ARN."""
    import json

    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-fl-deliver-")
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "vpc-flow-logs.amazonaws.com"},
            "Action": "sts:AssumeRole"}]}),
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda: iam.delete_role(RoleName=name))
    iam.put_role_policy(
        RoleName=name, PolicyName="deliver-flow-logs",
        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow",
            "Action": ["logs:CreateLogStream", "logs:PutLogEvents", "logs:DescribeLogGroups",
                       "logs:DescribeLogStreams"],
            "Resource": "*"}]}),
    )
    ctx.on_cleanup(lambda: iam.delete_role_policy(RoleName=name, PolicyName="deliver-flow-logs"))
    return arn


def _cwl_flow_log(ctx, vpc: str, group: str, role_arn: str, **extra) -> str:
    """One VPC flow log to a CloudWatch Logs group, retried while a fresh role is not yet usable."""
    kw = {"ResourceIds": [vpc], "ResourceType": "VPC", "TrafficType": "ALL",
          "LogGroupName": group, "DeliverLogsPermissionArn": role_arn}
    kw.update(extra)
    deadline = time.monotonic() + 90.0
    while True:
        resp = _create_flow_logs(ctx, **kw)
        if resp.get("Unsuccessful") == [] and len(resp.get("FlowLogIds") or []) == 1:
            return resp["FlowLogIds"][0]
        if time.monotonic() >= deadline:
            raise AssertionError(
                f"CreateFlowLogs to log group {group!r} did not create one flow log within 90s: "
                f"FlowLogIds={resp.get('FlowLogIds')!r} Unsuccessful={resp.get('Unsuccessful')!r}"
            )
        time.sleep(5.0)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
