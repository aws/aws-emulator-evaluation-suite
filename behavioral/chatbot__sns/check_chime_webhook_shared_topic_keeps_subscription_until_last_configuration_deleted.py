"""chime-webhook-shared-topic-keeps-subscription-until-last-configuration-deleted."""
from __future__ import annotations

import json
import time

from urllib.parse import urlparse

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "chime-webhook-shared-topic-keeps-subscription-until-last-configuration-deleted"
GROUP = "subscription"
SERVICES = ["chatbot", "sns"]

CHAT_LABELS = ["global", "sns-api", "chatbot"]
LABEL = [{"Key": "sim2real", "Value": "chatbot-shared-topic"}]


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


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


def _chat_role(ctx, iam) -> str:
    name = ctx.unique_name("sim2real-xsvc-chat-")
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
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust), Tags=LABEL)
    ctx.on_cleanup(_teardown(lambda r=name: iam.delete_role(RoleName=r), "NoSuchEntity"))
    return arn["Role"]["Arn"]


def _drop_config(chatbot, arn: str):
    return _teardown(
        lambda: chatbot.delete_chime_webhook_configuration(ChatConfigurationArn=arn),
        "ResourceNotFoundException",
    )


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Two Chime webhook configurations on one SNS topic share a single chat subscription, which
    survives deleting one configuration and goes only when the last one is deleted.
    """
    sns = ctx.client("sns")
    iam = ctx.client("iam")
    chatbot = ctx.client("chatbot")
    role_arn = _chat_role(ctx, iam)
    hook = _webhook_url(ctx)

    def topic() -> str:
        arn = sns.create_topic(Name=ctx.unique_name("sim2real-xsvc-alerts-"), Tags=LABEL)["TopicArn"]
        ctx.on_cleanup(_teardown(lambda t=arn: sns.delete_topic(TopicArn=t), "NotFound"))
        return arn

    def configure(name: str, topics: list[str]) -> str:
        made = chatbot.create_chime_webhook_configuration(
            WebhookDescription="chat notifications", WebhookUrl=hook, SnsTopicArns=topics,
            IamRoleArn=role_arn, ConfigurationName=name, LoggingLevel="NONE",
        )["WebhookConfiguration"]
        arn = made["ChatConfigurationArn"]
        ctx.on_cleanup(_drop_config(chatbot, arn))
        want = f"arn:aws:chatbot::{ctx.account}:chat-configuration/chime-webhook/{name}"
        assert arn == want, f"configuration {name!r} came back as ARN {arn!r}, expected {want!r}"
        return arn

    def confirmed(topic_arn: str) -> list[dict]:
        return _poll(
            ctx,
            lambda: _chatbot_subscriptions(sns, topic_arn),
            lambda s: bool(s) and all(x["SubscriptionArn"] != "PendingConfirmation" for x in s),
            f"no confirmed chat subscription reached {topic_arn}",
        )

    def released(topic_arn: str) -> list[dict]:
        return _poll(
            ctx,
            lambda: _chatbot_subscriptions(sns, topic_arn),
            lambda s: s == [],
            f"the chat subscription stayed on {topic_arn}",
        )

    solo_topic = topic()
    solo = configure(ctx.unique_name("sim2real-xsvc-solo-"), [solo_topic])
    confirmed(solo_topic)
    chatbot.delete_chime_webhook_configuration(ChatConfigurationArn=solo)
    started = time.monotonic()
    released(solo_topic)
    release_s = time.monotonic() - started

    shared = topic()
    first = configure(ctx.unique_name("sim2real-xsvc-one-"), [shared])
    second = configure(ctx.unique_name("sim2real-xsvc-two-"), [shared])
    subs = confirmed(shared)
    sub_arns = {s["SubscriptionArn"] for s in subs}
    assert len(sub_arns) == 1, f"two configurations on one topic made {len(sub_arns)} subscriptions"

    chatbot.delete_chime_webhook_configuration(ChatConfigurationArn=first)
    window = max(10.0, 3 * release_s)
    deadline = time.monotonic() + window
    lost = []
    while time.monotonic() < deadline:
        now = {s["SubscriptionArn"] for s in _chatbot_subscriptions(sns, shared)}
        if now != sub_arns:
            lost.append(sorted(now))
        time.sleep(2)
    assert lost == [], (
        f"with one configuration left the topic's chat subscription changed within {window:.0f}s: "
        f"{lost!r}"
    )

    kept = chatbot.describe_chime_webhook_configurations(ChatConfigurationArn=second)
    kept_topics = [c["SnsTopicArns"] for c in kept["WebhookConfigurations"]]
    assert kept_topics == [[shared]], f"the remaining configuration lists topics {kept_topics!r}"

    chatbot.delete_chime_webhook_configuration(ChatConfigurationArn=second)
    gone = released(shared)
    assert gone == [], f"chat subscriptions left after the last configuration went: {gone!r}"

if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
