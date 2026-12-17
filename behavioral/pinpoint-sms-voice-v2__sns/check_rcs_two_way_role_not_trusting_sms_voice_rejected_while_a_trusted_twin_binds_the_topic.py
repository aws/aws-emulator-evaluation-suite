"""rcs-two-way-role-not-trusting-sms-voice-rejected-while-a-trusted-twin-binds-the-topic."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "rcs-two-way-role-not-trusting-sms-voice-rejected-while-a-trusted-twin-binds-the-topic"
GROUP = "two-way-messaging"
SERVICES = ["pinpoint-sms-voice-v2", "sns"]

_ROLE_REFUSED = (
    "ValidationException",
    'Validation Error Occurred - Reason="RESOURCE_NOT_ACCESSIBLE" Fields="twoWayChannelRole"',
    "RESOURCE_NOT_ACCESSIBLE",
    [{"Name": "twoWayChannelRole", "Message": "MEMBER_IS_INVALID"}],
)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple:
    """(code, message, reason, fields) of the error ``fn`` raises; a success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return (err.get("Code"), err.get("Message"), exc.response.get("Reason"),
                exc.response.get("Fields"))
    raise AssertionError(f"expected the update to be refused, but it succeeded: {result!r}")


def _trust(service: str, account: str) -> str:
    return json.dumps({"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": service}, "Action": "sts:AssumeRole",
        "Condition": {"StringEquals": {"aws:SourceAccount": account}},
    }]})


def _publish_role(ctx, iam, topic_arn: str, service: str) -> str:
    """A role trusted by ``service`` whose inline policy allows sns:Publish on the topic."""
    name = ctx.unique_name("sim2real-xsvc-twoway-")
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=_trust(service, ctx.account),
                          Tags=[{"Key": "sim2real", "Value": name}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="publish-inbound", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "sns:Publish", "Resource": topic_arn}],
    }))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="publish-inbound"),
        "NoSuchEntity"))
    return arn


def _enable_once_assumable(sms, agent_id: str, topic_arn: str, role_arn: str) -> dict:
    """UpdateRcsAgent enabling two-way; a role's trust can take seconds to reach the service."""
    delay = 2.0
    for attempt in range(10):
        try:
            return sms.update_rcs_agent(RcsAgentId=agent_id, TwoWayEnabled=True,
                                        TwoWayChannelArn=topic_arn, TwoWayChannelRole=role_arn)
        except ClientError as exc:
            if exc.response.get("Reason") != "RESOURCE_NOT_ACCESSIBLE" or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 30.0)
    raise AssertionError("unreachable")


def _delete_agent(sms, agent_id: str) -> None:
    """DeleteRcsAgent, then poll until the agent reads not-found, so its role outlives it."""
    try:
        sms.delete_rcs_agent(RcsAgentId=agent_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + 60
    while True:
        try:
            sms.describe_rcs_agents(RcsAgentIds=[agent_id])
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError("RCS agent still described 60 s after its delete")
        time.sleep(2)


def _agent(sms, agent_id: str) -> dict:
    rows = sms.describe_rcs_agents(RcsAgentIds=[agent_id])["RcsAgents"]
    assert len(rows) == 1, f"DescribeRcsAgents by one id returned {len(rows)} agents"
    return rows[0]


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An RCS agent's two-way channel role must be one sms-voice.amazonaws.com can assume: a role
    trusting another service, with the same sns:Publish policy, is refused and leaves two-way off,
    while its twin trusting sms-voice binds the SNS topic and the role.

    Reference: https://docs.aws.amazon.com/sms-voice/latest/userguide/rcs-inbound.html
    """
    sns = ctx.client("sns")
    iam = ctx.client("iam")
    sms = ctx.client("pinpoint-sms-voice-v2")

    topic_name = ctx.unique_name("sim2real-xsvc-inbound-")
    topic_arn = sns.create_topic(Name=topic_name,
                                 Tags=[{"Key": "sim2real", "Value": topic_name}])["TopicArn"]
    ctx.on_cleanup(_teardown(lambda: sns.delete_topic(TopicArn=topic_arn), "NotFound"))

    trusted_arn = _publish_role(ctx, iam, topic_arn, "sms-voice.amazonaws.com")
    other_arn = _publish_role(ctx, iam, topic_arn, "lambda.amazonaws.com")

    marker = ctx.unique_name("sim2real-xsvc-rcs-")
    agent_id = sms.create_rcs_agent(Tags=[{"Key": "sim2real", "Value": marker}])["RcsAgentId"]
    ctx.on_cleanup(lambda: _delete_agent(sms, agent_id))

    # Positive control: a role that trusts sms-voice binds the topic.
    bound = _enable_once_assumable(sms, agent_id, topic_arn, trusted_arn)
    assert (bound["TwoWayEnabled"], bound.get("TwoWayChannelArn"),
            bound.get("TwoWayChannelRole")) == (True, topic_arn, trusted_arn), (
        f"the trusted role's update answered {bound!r}")
    off = sms.update_rcs_agent(RcsAgentId=agent_id, TwoWayEnabled=False)
    assert off["TwoWayEnabled"] is False, f"disabling two-way answered {off!r}"

    # Break exactly one thing: the role trusts lambda.amazonaws.com instead of sms-voice.
    got = _refusal(lambda: sms.update_rcs_agent(
        RcsAgentId=agent_id, TwoWayEnabled=True, TwoWayChannelArn=topic_arn,
        TwoWayChannelRole=other_arn))
    assert got == _ROLE_REFUSED, f"a role sms-voice cannot assume was answered {got!r}"

    after = _agent(sms, agent_id)
    assert (after["TwoWayEnabled"], after.get("TwoWayChannelArn"),
            after.get("TwoWayChannelRole")) == (False, None, None), (
        f"the refused update changed the agent: {after!r}")

    # Twin: the identical update naming the sms-voice-trusted role binds the topic again.
    again = sms.update_rcs_agent(RcsAgentId=agent_id, TwoWayEnabled=True,
                                 TwoWayChannelArn=topic_arn, TwoWayChannelRole=trusted_arn)
    assert (again["TwoWayEnabled"], again.get("TwoWayChannelRole")) == (True, trusted_arn), (
        f"the update with the trusted twin answered {again!r}")

    final = _agent(sms, agent_id)
    assert (final["TwoWayEnabled"], final.get("TwoWayChannelArn"),
            final.get("TwoWayChannelRole")) == (True, topic_arn, trusted_arn), (
        f"DescribeRcsAgents after the twin's update read {final!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
