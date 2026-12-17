"""create-flow-logs-batch-with-one-existing-subnet-flow-log-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-flow-logs-batch-with-one-existing-subnet-flow-log-rejected"
GROUP = "error-semantics"
SERVICES = ["ec2"]

_FLOW_LOG_ID = re.compile(r"fl-[0-9a-f]{17}")
_VPC_ID = re.compile(r"vpc-[0-9a-f]{17}")
_SUBNET_ID = re.compile(r"subnet-[0-9a-f]{17}")


def _undo(fn, *not_found):
    """Run ``fn``; only the resource's own not-found codes are swallowed."""

    def runner() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return runner


def _clear_log_group(logs, name, budget_s=120.0):
    """Delete ``name`` until three reads in a row find it absent; a late recreate is re-deleted."""
    deadline = time.monotonic() + budget_s
    clean = 0
    while True:
        listed = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in listed):
            clean = 0
            _undo(lambda: logs.delete_log_group(logGroupName=name), "ResourceNotFoundException")()
        else:
            clean += 1
        if clean >= 3:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"log group {name!r} kept coming back for {budget_s} s")
        time.sleep(2)


def _flow_logs_on(ec2, subnet_id):
    """Flow log ids attached to ``subnet_id``, every page."""
    ids, token = [], None
    while True:
        kwargs = {"Filters": [{"Name": "resource-id", "Values": [subnet_id]}]}
        if token:
            kwargs["NextToken"] = token
        page = ec2.describe_flow_logs(**kwargs)
        ids += [f["FlowLogId"] for f in page.get("FlowLogs", [])]
        token = page.get("NextToken")
        if not token:
            return sorted(ids)


def _until_listed(ec2, subnet_id, want):
    deadline = time.monotonic() + 90
    while True:
        seen = _flow_logs_on(ec2, subnet_id)
        if seen == want:
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"subnet flow logs read {seen!r}, expected {want!r}")
        time.sleep(2)


def _drop_flow_log(ec2, flow_log_id):
    def runner() -> None:
        _undo(lambda: ec2.delete_flow_logs(FlowLogIds=[flow_log_id]), "InvalidFlowLogId.NotFound")()
        deadline = time.monotonic() + 90
        while True:
            if not ec2.describe_flow_logs(FlowLogIds=[flow_log_id]).get("FlowLogs"):
                return
            if time.monotonic() > deadline:
                raise AssertionError(f"flow log {flow_log_id} still listed after its delete")
            time.sleep(2)

    return runner


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A CreateFlowLogs batch over two subnets, one already holding that exact flow log, fails whole
    with FlowLogAlreadyExists and creates nothing for the other subnet; once the existing flow log
    is deleted the identical batch creates both, with an empty Unsuccessful list.
    """
    ec2 = ctx.client("ec2")
    iam = ctx.client("iam")
    logs = ctx.client("logs")
    label = ctx.unique_name("sim2real-flbatch-")

    role = iam.create_role(
        RoleName=label,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Principal": {"Service": "vpc-flow-logs.amazonaws.com"},
                           "Action": "sts:AssumeRole",
                           "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}}}],
        }),
        Tags=[{"Key": "sim2real", "Value": label}],
    )["Role"]
    ctx.on_cleanup(_undo(lambda: iam.delete_role(RoleName=label), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:aws[a-z-]*:iam::{ctx.account}:role/{re.escape(label)}", role["Arn"]), (
        f"the delivery role ARN {role['Arn']!r} does not name this account and role"
    )
    group = f"/sim2real/{label}"
    group_arn = f"arn:{role['Arn'].split(':')[1]}:logs:{ctx.region}:{ctx.account}:log-group:{group}"
    iam.put_role_policy(RoleName=label, PolicyName="deliver", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow",
                       "Action": ["logs:CreateLogStream", "logs:PutLogEvents", "logs:DescribeLogStreams"],
                       "Resource": [group_arn, f"{group_arn}:*"]}],
    }))
    ctx.on_cleanup(_undo(lambda: iam.delete_role_policy(RoleName=label, PolicyName="deliver"),
                         "NoSuchEntity"))
    logs.create_log_group(logGroupName=group, tags={"sim2real": label})
    ctx.on_cleanup(lambda: _clear_log_group(logs, group))

    def named(kind):
        return [{"ResourceType": kind, "Tags": [{"Key": "Name", "Value": label},
                                                {"Key": "sim2real", "Value": label}]}]

    vpc = ec2.create_vpc(CidrBlock="10.61.0.0/16", TagSpecifications=named("vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(_undo(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    assert _VPC_ID.fullmatch(vpc), f"VPC id {vpc!r}"
    subnets = []
    for cidr in ("10.61.1.0/24", "10.61.2.0/24"):
        sid = ec2.create_subnet(VpcId=vpc, CidrBlock=cidr, TagSpecifications=named("subnet"))["Subnet"]["SubnetId"]
        ctx.on_cleanup(_undo(lambda sid=sid: ec2.delete_subnet(SubnetId=sid), "InvalidSubnetID.NotFound"))
        assert _SUBNET_ID.fullmatch(sid), f"subnet id {sid!r}"
        subnets.append(sid)
    held, free = subnets

    def create(resource_ids):
        return ec2.create_flow_logs(
            ResourceIds=resource_ids, ResourceType="Subnet", TrafficType="ALL",
            LogDestinationType="cloud-watch-logs", LogGroupName=group,
            DeliverLogsPermissionArn=role["Arn"], TagSpecifications=named("vpc-flow-log"),
        )

    first = None
    for attempt in range(10):
        resp = create([held])
        for fid in resp.get("FlowLogIds", []):
            ctx.on_cleanup(_drop_flow_log(ec2, fid))
        if resp.get("FlowLogIds"):
            first = resp
            break
        # A just-created delivery role can be refused until IAM has propagated it.
        time.sleep(min(2 ** attempt, 10))
    assert first is not None, f"the first flow log was never created: {resp!r}"
    assert first.get("Unsuccessful", []) == [], f"the first create reported {first['Unsuccessful']!r}"
    (held_log,) = first["FlowLogIds"]
    assert _FLOW_LOG_ID.fullmatch(held_log), f"flow log id {held_log!r}"
    _until_listed(ec2, held, [held_log])

    def refusal():
        try:
            answer = create([held, free])
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
        for fid in answer.get("FlowLogIds", []):
            ctx.on_cleanup(_drop_flow_log(ec2, fid))
        raise AssertionError(f"the batch with a duplicate was expected to be refused: {answer!r}")

    got = refusal()
    want = ("FlowLogAlreadyExists",
            "Error. There is an existing Flow Log with the same configuration and log destination.")
    assert got == want, f"the batch holding a duplicate answered {got!r}, expected {want!r}"
    assert _flow_logs_on(ec2, free) == [], "the refused batch created a flow log on the other subnet"
    assert _flow_logs_on(ec2, held) == [held_log], "the refused batch changed the held subnet"

    _drop_flow_log(ec2, held_log)()
    _until_listed(ec2, held, [])
    batch = create([held, free])
    made = batch.get("FlowLogIds", [])
    for fid in made:
        ctx.on_cleanup(_drop_flow_log(ec2, fid))
    assert batch.get("Unsuccessful", []) == [], f"the identical batch reported {batch['Unsuccessful']!r}"
    assert len(made) == 2 and all(_FLOW_LOG_ID.fullmatch(f) for f in made), f"the batch made {made!r}"
    assert held_log not in made, "the recreated flow log reused the deleted flow log's id"
    deadline = time.monotonic() + 90
    while True:
        per_subnet = {s: _flow_logs_on(ec2, s) for s in (held, free)}
        if all(len(v) == 1 for v in per_subnet.values()) or time.monotonic() > deadline:
            break
        time.sleep(2)
    on_both = sorted(f for v in per_subnet.values() for f in v)
    assert all(len(v) == 1 for v in per_subnet.values()), f"per-subnet flow logs {per_subnet!r}"
    assert on_both == sorted(made), f"the subnets hold {on_both!r}, the batch made {sorted(made)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
