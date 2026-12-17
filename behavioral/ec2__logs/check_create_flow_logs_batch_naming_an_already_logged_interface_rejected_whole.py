"""create-flow-logs-batch-naming-an-already-logged-interface-rejected-whole."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-flow-logs-batch-naming-an-already-logged-interface-rejected-whole"
GROUP = "flow-log-batch"
SERVICES = ["ec2", "logs"]

_TAG = [{"Key": "sim2real", "Value": CHECK}]
_DUPLICATE = ("FlowLogAlreadyExists",
              "Error. There is an existing Flow Log with the same configuration and log destination.")


def _gone_ok(undo, *codes: str):
    """A teardown that raises on any error but the resource's own not-found ``codes``."""

    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return go


def _wait_for(probe, what: str, budget_s: float):
    """Poll ``probe`` every 2 s until it is truthy; fail naming ``what`` once ``budget_s`` is spent."""
    stop = time.monotonic() + budget_s
    while True:
        got = probe()
        if got:
            return got
        if time.monotonic() > stop:
            raise AssertionError(f"gave up after {budget_s:.0f}s waiting for {what}")
        time.sleep(2)


def _delivery_role(ctx, group_arn: str) -> str:
    """A role the flow-log service assumes, allowed to write streams of one log group only."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-xsvc-flowrole-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "sts:AssumeRole",
        "Principal": {"Service": "vpc-flow-logs.amazonaws.com"},
        "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
    }]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust), Tags=_TAG)["Role"]["Arn"]
    ctx.on_cleanup(_gone_ok(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    write = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Action": ["logs:CreateLogStream", "logs:PutLogEvents", "logs:DescribeLogStreams"],
        "Resource": [group_arn, f"{group_arn}:log-stream:*"],
    }]}
    iam.put_role_policy(RoleName=name, PolicyName="write-one-group", PolicyDocument=json.dumps(write))
    ctx.on_cleanup(_gone_ok(lambda: iam.delete_role_policy(RoleName=name, PolicyName="write-one-group"),
                            "NoSuchEntity"))
    return arn


def _interface(ctx, ec2, subnet: str) -> str:
    eni = ec2.create_network_interface(
        SubnetId=subnet, Description=ctx.unique_name("sim2real-xsvc-eni-"),
        TagSpecifications=[{"ResourceType": "network-interface", "Tags": _TAG}],
    )["NetworkInterface"]["NetworkInterfaceId"]
    ctx.on_cleanup(_gone_ok(lambda: ec2.delete_network_interface(NetworkInterfaceId=eni),
                            "InvalidNetworkInterfaceID.NotFound"))
    assert re.fullmatch(r"eni-[0-9a-f]+", eni), f"CreateNetworkInterface returned an id shaped {len(eni)} chars"
    return eni


def _refusal(call) -> tuple[str, str]:
    """``(code, message)`` of the error ``call`` raises; a success fails the check instead."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the request to be refused, but it answered {answer!r}")


def _flow_logs_on(ec2, eni: str) -> list[str]:
    found = ec2.describe_flow_logs(Filters=[{"Name": "resource-id", "Values": [eni]}])["FlowLogs"]
    return sorted(f["FlowLogId"] for f in found)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A CreateFlowLogs naming an interface already logged to a group beside a new one is refused whole
    as FlowLogAlreadyExists and logs neither; the new interface named alone is then logged, and both
    flow logs resolve to the same CloudWatch Logs group as their destination.
    """
    ec2 = ctx.client("ec2")
    logs = ctx.client("logs")
    subnet = ctx.network().subnet_ids[0]

    group = ctx.unique_name("/sim2real-xsvc/flowlogs-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_gone_ok(lambda: logs.delete_log_group(logGroupName=group), "ResourceNotFoundException"))
    group_arn = f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:{group}"
    role_arn = _delivery_role(ctx, group_arn)

    logged, fresh = _interface(ctx, ec2, subnet), _interface(ctx, ec2, subnet)
    settings = dict(ResourceType="NetworkInterface", TrafficType="ALL", LogDestinationType="cloud-watch-logs",
                    LogGroupName=group, DeliverLogsPermissionArn=role_arn, MaxAggregationInterval=60)

    def first_flow_log():
        try:
            answer = ec2.create_flow_logs(ResourceIds=[logged], **settings, TagSpecifications=[
                {"ResourceType": "vpc-flow-log", "Tags": _TAG}])
        except ClientError as exc:
            # A just-created role can be refused as not assumable until IAM has propagated it.
            if exc.response["Error"]["Code"] == "InvalidParameter":
                return None
            raise
        return answer

    control = _wait_for(first_flow_log, "the first flow log to be accepted", 90)
    assert control["Unsuccessful"] == [] and len(control["FlowLogIds"]) == 1, (
        f"the first flow log was not created cleanly: {control!r}"
    )
    original = control["FlowLogIds"][0]
    ctx.on_cleanup(_gone_ok(lambda: ec2.delete_flow_logs(FlowLogIds=[original]), "InvalidFlowLogId.NotFound"))
    assert re.fullmatch(r"fl-[0-9a-f]+", original), f"CreateFlowLogs returned a flow log id shaped {len(original)} chars"

    def mixed_batch():
        answer = ec2.create_flow_logs(ResourceIds=[logged, fresh], **settings, TagSpecifications=[
            {"ResourceType": "vpc-flow-log", "Tags": _TAG}])
        for made in answer.get("FlowLogIds", []):
            ctx.on_cleanup(_gone_ok(lambda f=made: ec2.delete_flow_logs(FlowLogIds=[f]), "InvalidFlowLogId.NotFound"))
        return answer

    refused = _refusal(mixed_batch)
    assert refused == _DUPLICATE, (
        f"a batch naming an already-logged interface beside a new one answered {refused!r}, "
        f"expected the whole request refused {_DUPLICATE!r}"
    )
    assert _flow_logs_on(ec2, fresh) == [], (
        f"the refused batch still created a flow log on the new interface: {_flow_logs_on(ec2, fresh)!r}"
    )
    assert _flow_logs_on(ec2, logged) == [original], (
        f"the already-logged interface's flow logs read {_flow_logs_on(ec2, logged)!r}, expected only the first"
    )

    alone = ec2.create_flow_logs(ResourceIds=[fresh], **settings, TagSpecifications=[
        {"ResourceType": "vpc-flow-log", "Tags": _TAG}])
    for flow_log in alone.get("FlowLogIds", []):
        ctx.on_cleanup(_gone_ok(lambda f=flow_log: ec2.delete_flow_logs(FlowLogIds=[f]), "InvalidFlowLogId.NotFound"))
    assert alone.get("Unsuccessful") == [] and len(alone.get("FlowLogIds", [])) == 1, (
        f"the new interface named alone was not logged cleanly: {alone!r}"
    )
    assert re.fullmatch(r"fl-[0-9a-f]+", alone["FlowLogIds"][0]), "the second flow log id is not shaped fl-<hex>"
    assert _flow_logs_on(ec2, fresh) == alone["FlowLogIds"], (
        f"the new interface's flow logs read {_flow_logs_on(ec2, fresh)!r}, expected {alone['FlowLogIds']!r}"
    )

    both = ec2.describe_flow_logs(FlowLogIds=[original, *alone["FlowLogIds"]])["FlowLogs"]
    targets = sorted((f["ResourceId"], f["LogDestinationType"], f.get("LogGroupName"),
                      f.get("DeliverLogsPermissionArn"))
                     for f in both)
    expect = sorted((eni, "cloud-watch-logs", group, role_arn) for eni in (logged, fresh))
    assert targets == expect, f"the two flow logs resolve to destinations {targets!r}, expected {expect!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
