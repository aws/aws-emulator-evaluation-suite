"""chime-webhook-configuration-subscribes-and-releases-its-topic."""
from __future__ import annotations

import json
import time

from urllib.parse import urlparse

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "chime-webhook-configuration-subscribes-and-releases-its-topic"
GROUP = "subscription"
SERVICES = ["chatbot", "sns"]

CHAT_LABELS = ["global", "sns-api", "chatbot"]
LABEL = [{"Key": "sim2real", "Value": "chatbot-topic-lifecycle"}]


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _error_code(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` raises; a success raises naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call returned {result!r}")


def _chatbot_subscriptions(sns, topic_arn: str) -> list[dict]:
    """Every subscription on ``topic_arn`` delivering to the chat service's SNS receiver."""
    found = []
    for page in sns.get_paginator("list_subscriptions_by_topic").paginate(TopicArn=topic_arn):
        found.extend(s for s in page["Subscriptions"] if _is_chat_endpoint(s["Endpoint"]))
    return found


def _is_chat_endpoint(endpoint: str) -> bool:
    """An HTTPS endpoint whose leading host labels name the chat service's SNS receiver."""
    parsed = urlparse(endpoint)
    return parsed.scheme == "https" and (parsed.hostname or "").split(".")[:3] == CHAT_LABELS


def _poll(ctx, read, done, what: str, limit_s: float = 180.0):
    left = ctx.time_left()
    cap = limit_s if left is None else max(5.0, min(limit_s, left - 60.0))
    deadline = time.monotonic() + cap
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} within {cap:.0f}s; last read {value!r}")
        time.sleep(2)


def _webhook_url(ctx) -> str:
    hook = ctx.unique_name("hook").replace("_", "-")
    return f"https://hooks.chime.aws/incomingwebhooks/{hook}?token={hook}t"


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A Chime webhook configuration subscribes the chat service's HTTPS endpoint to its SNS topic,
    the subscription confirms, and deleting the configuration removes it from the topic.
    """
    sns = ctx.client("sns")
    iam = ctx.client("iam")
    chatbot = ctx.client("chatbot")

    topic_name = ctx.unique_name("sim2real-xsvc-alerts-")
    topic = sns.create_topic(Name=topic_name, Tags=LABEL)["TopicArn"]
    ctx.on_cleanup(_teardown(lambda t=topic: sns.delete_topic(TopicArn=t), "NotFound"))
    want_topic = f"arn:aws:sns:{ctx.region}:{ctx.account}:{topic_name}"
    assert topic == want_topic, f"topic ARN was {topic!r}, expected {want_topic!r}"

    role_name = ctx.unique_name("sim2real-xsvc-chat-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "chatbot.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }
        ],
    }
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust), Tags=LABEL
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda r=role_name: iam.delete_role(RoleName=r), "NoSuchEntity"))
    want_role = f"arn:aws:iam::{ctx.account}:role/{role_name}"
    assert role_arn == want_role, f"role ARN was {role_arn!r}, expected {want_role!r}"

    before = _chatbot_subscriptions(sns, topic)
    assert before == [], f"a new topic already carried chat subscriptions: {before!r}"

    config_name = ctx.unique_name("sim2real-xsvc-life-")
    config = chatbot.create_chime_webhook_configuration(
        WebhookDescription="topic subscription lifecycle",
        WebhookUrl=_webhook_url(ctx),
        SnsTopicArns=[topic],
        IamRoleArn=role_arn,
        ConfigurationName=config_name,
        LoggingLevel="NONE",
    )["WebhookConfiguration"]
    config_arn = config["ChatConfigurationArn"]
    ctx.on_cleanup(
        _teardown(
            lambda a=config_arn: chatbot.delete_chime_webhook_configuration(ChatConfigurationArn=a),
            "ResourceNotFoundException",
        )
    )
    want_config = f"arn:aws:chatbot::{ctx.account}:chat-configuration/chime-webhook/{config_name}"
    assert config_arn == want_config, (
        f"configuration ARN was {config_arn!r}, expected {want_config!r}"
    )

    subs = _poll(
        ctx,
        lambda: _chatbot_subscriptions(sns, topic),
        lambda s: bool(s) and all(x["SubscriptionArn"] != "PendingConfirmation" for x in s),
        "the topic never showed a confirmed chat subscription",
    )
    assert len({s["SubscriptionArn"] for s in subs}) == 1, (
        f"expected one chat subscription on the topic, got {subs!r}"
    )
    sub = subs[0]
    sub_prefix, _, sub_id = sub["SubscriptionArn"].rpartition(":")
    assert sub_prefix == topic and len(sub_id) == 36 and sub_id.count("-") == 4, (
        f"subscription ARN {sub['SubscriptionArn']!r} is not the topic ARN and a UUID"
    )
    assert sub["Protocol"] == "https", f"chat subscription protocol was {sub['Protocol']!r}"
    assert sub["TopicArn"] == topic, f"subscription names topic {sub['TopicArn']!r}, expected {topic!r}"

    attrs = sns.get_subscription_attributes(SubscriptionArn=sub["SubscriptionArn"])["Attributes"]
    assert attrs["PendingConfirmation"] == "false", (
        f"subscription PendingConfirmation was {attrs['PendingConfirmation']!r}"
    )
    assert attrs["Endpoint"] == sub["Endpoint"], f"subscription endpoint read {attrs['Endpoint']!r}"
    assert attrs["Owner"] == ctx.account, "the chat subscription is not owned by the topic's account"

    chatbot.delete_chime_webhook_configuration(ChatConfigurationArn=config_arn)

    remaining = _poll(
        ctx,
        lambda: _chatbot_subscriptions(sns, topic),
        lambda s: s == [],
        "the chat subscription stayed on the topic after its configuration was deleted",
    )
    assert remaining == [], f"chat subscriptions left on the topic: {remaining!r}"

    listed = chatbot.describe_chime_webhook_configurations(ChatConfigurationArn=config_arn)
    assert listed["WebhookConfigurations"] == [], (
        f"the deleted configuration still describes: {listed['WebhookConfigurations']!r}"
    )
    code, message = _error_code(
        lambda: chatbot.update_chime_webhook_configuration(
            ChatConfigurationArn=config_arn, SnsTopicArns=[topic]
        )
    )
    assert code == "ResourceNotFoundException", f"updating the deleted configuration gave {code!r}"
    assert message == f"Chat Configuration with ARN {config_arn} not found.", (
        f"updating the deleted configuration said {message!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
