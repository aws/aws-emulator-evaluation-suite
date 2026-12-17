"""rcs-two-way-channel-other-than-an-sns-topic-rejected-and-disabling-clears-the-topic."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "rcs-two-way-channel-other-than-an-sns-topic-rejected-and-disabling-clears-the-topic"
GROUP = "two-way-messaging"
SERVICES = ["pinpoint-sms-voice-v2", "sns"]

_CHANNEL_REFUSED = (
    "ValidationException",
    'Validation Error Occurred - Reason="INVALID_PARAMETER" Fields="twoWayChannelArn"',
    "INVALID_PARAMETER",
    [{"Name": "twoWayChannelArn", "Message": "MEMBER_IS_INVALID"}],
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


def _inbound_role(ctx, iam, topic_arn: str) -> str:
    """A role sms-voice.amazonaws.com may assume to publish to the inbound topic."""
    name = ctx.unique_name("sim2real-xsvc-inrole-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "sms-voice.amazonaws.com"},
        "Action": "sts:AssumeRole",
        "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
    }]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": name}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="topic-publish", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "sns:Publish", "Resource": topic_arn}],
    }))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="topic-publish"),
        "NoSuchEntity"))
    return arn


def _bind(sms, agent_id: str, channel_arn: str, role_arn: str) -> dict:
    """Enable two-way on ``channel_arn``; a new role's trust can take seconds to reach the service."""
    delay = 2.0
    for attempt in range(10):
        try:
            return sms.update_rcs_agent(RcsAgentId=agent_id, TwoWayEnabled=True,
                                        TwoWayChannelArn=channel_arn, TwoWayChannelRole=role_arn)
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


def _channel(sms, agent_id: str) -> tuple:
    rows = sms.describe_rcs_agents(RcsAgentIds=[agent_id])["RcsAgents"]
    assert len(rows) == 1, f"DescribeRcsAgents by one id returned {len(rows)} agents"
    row = rows[0]
    return row["TwoWayEnabled"], row.get("TwoWayChannelArn"), row.get("TwoWayChannelRole")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """An RCS agent's two-way channel is an SNS topic: an ARN of another service is refused and
    leaves two-way off, the topic ARN binds with its role, and disabling two-way clears both.

    Reference: https://docs.aws.amazon.com/sms-voice/latest/userguide/rcs-inbound.html
    """
    sns = ctx.client("sns")
    iam = ctx.client("iam")
    sms = ctx.client("pinpoint-sms-voice-v2")

    topic_name = ctx.unique_name("sim2real-xsvc-rcsin-")
    topic_arn = sns.create_topic(Name=topic_name,
                                 Tags=[{"Key": "sim2real", "Value": topic_name}])["TopicArn"]
    ctx.on_cleanup(_teardown(lambda: sns.delete_topic(TopicArn=topic_arn), "NotFound"))
    role_arn = _inbound_role(ctx, iam, topic_arn)

    marker = ctx.unique_name("sim2real-xsvc-rcsagent-")
    created = sms.create_rcs_agent(Tags=[{"Key": "sim2real", "Value": marker}])
    agent_id, agent_arn = created["RcsAgentId"], created["RcsAgentArn"]
    ctx.on_cleanup(lambda: _delete_agent(sms, agent_id))
    assert _channel(sms, agent_id) == (False, None, None), (
        f"a new agent's two-way settings read {_channel(sms, agent_id)!r}, expected off and unset")

    # Positive control on the legal neighbour first, so the role is known assumable.
    bound = _bind(sms, agent_id, topic_arn, role_arn)
    assert (bound["TwoWayChannelArn"], bound["TwoWayChannelRole"]) == (topic_arn, role_arn), (
        f"binding the topic answered {bound!r}")
    off = sms.update_rcs_agent(RcsAgentId=agent_id, TwoWayEnabled=False)
    assert (off["TwoWayEnabled"], off.get("TwoWayChannelArn"), off.get("TwoWayChannelRole")) == (
        False, None, None), f"disabling two-way answered {off!r}"
    assert _channel(sms, agent_id) == (False, None, None), (
        f"after disabling, DescribeRcsAgents read {_channel(sms, agent_id)!r}")

    # The agent's own ARN is a valid ARN, but not an SNS topic.
    got = _refusal(lambda: sms.update_rcs_agent(
        RcsAgentId=agent_id, TwoWayEnabled=True, TwoWayChannelArn=agent_arn,
        TwoWayChannelRole=role_arn))
    assert got == _CHANNEL_REFUSED, f"a non-topic two-way channel was answered {got!r}"
    assert _channel(sms, agent_id) == (False, None, None), (
        f"the refused update changed the agent: {_channel(sms, agent_id)!r}")

    rebound = _bind(sms, agent_id, topic_arn, role_arn)
    assert rebound["TwoWayEnabled"] is True, f"re-binding the topic answered {rebound!r}"
    assert _channel(sms, agent_id) == (True, topic_arn, role_arn), (
        f"DescribeRcsAgents after re-binding read {_channel(sms, agent_id)!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
