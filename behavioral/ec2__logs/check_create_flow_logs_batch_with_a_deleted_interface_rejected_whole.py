"""create-flow-logs-batch-with-a-deleted-interface-rejected-whole."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-flow-logs-batch-with-a-deleted-interface-rejected-whole"
GROUP = "flow-log-batch-refusal"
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


def _writer_role(ctx, iam, group_arn: str) -> str:
    """A role the flow-log service assumes to put events into one group."""
    name = ctx.unique_name("sim2real-xsvc-flwr-")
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
    iam.put_role_policy(RoleName=name, PolicyName="put-events", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_undo(lambda: iam.delete_role_policy(RoleName=name, PolicyName="put-events"),
                         "NoSuchEntity"))
    return arn


def _interface(ctx, ec2, subnet: str) -> str:
    eni = ec2.create_network_interface(
        SubnetId=subnet, Description="sim2real flow log batch member",
        TagSpecifications=[{"ResourceType": "network-interface", "Tags": _LABEL}],
    )["NetworkInterface"]["NetworkInterfaceId"]
    ctx.on_cleanup(_undo(lambda: ec2.delete_network_interface(NetworkInterfaceId=eni),
                         "InvalidNetworkInterfaceID.NotFound"))
    return eni


def _refusal(call) -> tuple[str, str]:
    """``(code, message)`` the call is refused with; a success fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the batch to be refused, but it answered {answer!r}")


def _flow_logs_of(ec2, eni: str) -> list[str]:
    rows = ec2.describe_flow_logs(Filters=[{"Name": "resource-id", "Values": [eni]}])["FlowLogs"]
    return sorted(r["FlowLogId"] for r in rows)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A CloudWatch Logs flow-log batch naming a live and a deleted interface is refused whole as
    InvalidNetworkInterfaceId.NotFound, not reported in Unsuccessful, and logs neither interface.
    """
    ec2 = ctx.client("ec2")
    logs = ctx.client("logs")
    iam = ctx.client("iam")
    subnet = ctx.network().subnet_ids[0]

    group = ctx.unique_name("/sim2real-xsvc/fl-refuse-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_undo(lambda: logs.delete_log_group(logGroupName=group),
                         "ResourceNotFoundException"))
    group_arn = f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:{group}"
    role = _writer_role(ctx, iam, group_arn)
    settings = dict(ResourceType="NetworkInterface", TrafficType="REJECT",
                    LogDestinationType="cloud-watch-logs", LogGroupName=group,
                    DeliverLogsPermissionArn=role,
                    TagSpecifications=[{"ResourceType": "vpc-flow-log", "Tags": _LABEL}])

    def create(ids):
        answer = ec2.create_flow_logs(ResourceIds=ids, **settings)
        for fl in answer.get("FlowLogIds") or []:
            ctx.on_cleanup(_undo(lambda f=fl: ec2.delete_flow_logs(FlowLogIds=[f]),
                                 "InvalidFlowLogId.NotFound"))
        return answer

    control_eni = _interface(ctx, ec2, subnet)
    control = None
    for attempt in range(10):
        try:
            control = create([control_eni])
            break
        except ClientError as exc:
            # A just-created role is refused as not assumable until IAM propagates it.
            if exc.response["Error"]["Code"] != "InvalidParameter" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    assert control["Unsuccessful"] == [] and len(control["FlowLogIds"]) == 1, (
        f"the control flow log on a live interface was not created cleanly: {control!r}"
    )

    live, dead = _interface(ctx, ec2, subnet), _interface(ctx, ec2, subnet)
    ec2.delete_network_interface(NetworkInterfaceId=dead)

    code, message = _refusal(lambda: create([live, dead]))
    assert code == "InvalidNetworkInterfaceId.NotFound", (
        f"a batch with a deleted interface was refused {code!r}, "
        "expected 'InvalidNetworkInterfaceId.NotFound'"
    )
    assert message.startswith("Unknown resource") and message.endswith(f" {dead}"), (
        f"the refusal reads {message!r}, expected it to name the deleted interface as unknown"
    )
    # Re-read across a settle window so a batch that logs either interface late still fails.
    settle = time.monotonic() + 15
    while True:
        live_logs, dead_logs = _flow_logs_of(ec2, live), _flow_logs_of(ec2, dead)
        assert live_logs == [] and dead_logs == [], (
            f"the refused batch logged {len(live_logs)} flow log(s) on the live interface and "
            f"{len(dead_logs)} on the deleted one, expected none on either"
        )
        if time.monotonic() > settle:
            break
        time.sleep(2)

    alone = create([live])
    assert alone["Unsuccessful"] == [] and len(alone["FlowLogIds"]) == 1, (
        f"the live interface named alone was not logged cleanly: {alone!r}"
    )
    stop = time.monotonic() + 60
    while _flow_logs_of(ec2, live) != alone["FlowLogIds"]:
        if time.monotonic() > stop:
            raise AssertionError(
                f"the live interface lists {len(_flow_logs_of(ec2, live))} flow log(s), "
                "expected only the one the retry created"
            )
        time.sleep(2)
    rows = ec2.describe_flow_logs(FlowLogIds=alone["FlowLogIds"])["FlowLogs"]
    assert [(r["LogGroupName"], r["DeliverLogsPermissionArn"]) for r in rows] == [(group, role)], (
        f"the retried flow log resolves to {[(r.get('LogGroupName'), r.get('DeliverLogsPermissionArn')) for r in rows]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
