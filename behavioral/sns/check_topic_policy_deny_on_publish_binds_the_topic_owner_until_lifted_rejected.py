"""topic-policy-deny-on-publish-binds-the-topic-owner-until-lifted-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "topic-policy-deny-on-publish-binds-the-topic-owner-until-lifted-rejected"
GROUP = "topic-policy"
SERVICES = ["sns"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a call that succeeds fails the check."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the publish was expected to be refused, but it returned {got!r}")


def _drain(sqs, url: str) -> list[str]:
    """Raw bodies one short receive yields; each is deleted once read."""
    got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=1)
    bodies = []
    for m in got.get("Messages", []):
        bodies.append(m["Body"])
        sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
    return bodies


def _await(sqs, url: str, want: str, *, tolerate: str = "", budget_s: float = 90.0) -> float:
    """Seconds until ``want`` arrives; any other body (but one starting ``tolerate``) fails."""
    start = time.monotonic()
    while True:
        bodies = _drain(sqs, url)
        stray = [b for b in bodies if b != want and not (tolerate and b.startswith(tolerate))]
        assert not stray, f"waiting for {want!r}, the queue delivered {stray!r}"
        if want in bodies:
            return time.monotonic() - start
        if time.monotonic() - start > budget_s:
            raise AssertionError(f"{want!r} did not arrive within {budget_s}s")
        time.sleep(1)


def _collect(sqs, url: str, latency_s: float) -> list[str]:
    """Every body received over ``max(10 s, 3L)``."""
    deadline = time.monotonic() + max(10.0, 3 * latency_s)
    seen: list[str] = []
    while True:
        seen.extend(_drain(sqs, url))
        if time.monotonic() >= deadline:
            return seen
        time.sleep(1)


def _publish_with_retry(sns, arn: str, body: str) -> None:
    """Publish ``body``, waiting out a lifted Deny that has not taken effect yet (bounded)."""
    for attempt in range(10):
        try:
            sns.publish(TopicArn=arn, Message=body)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AuthorizationError" or attempt == 9:
                raise
        # A replaced topic policy applies after a short propagation delay; only a publish still
        # refused by the lifted Deny waits here.
        time.sleep(min(2 ** attempt, 2))


def _assert_explicit_deny(got: tuple[str, str], what: str) -> None:
    """``got`` is AuthorizationError for SNS:Publish under a resource-policy explicit deny.

    The caller and topic ARNs the message embeds are run-specific; only its fixed parts are graded.
    """
    code, message = got
    assert code == "AuthorizationError", f"{what} must be AuthorizationError, got {code!r}"
    head = "User: arn:aws:"
    tail = " with an explicit deny in a resource-based policy"
    assert message.startswith(head) and message.endswith(tail), (
        f"{what}: the message must start {head!r} and end {tail!r}, got {message!r}"
    )
    action = " is not authorized to perform: SNS:Publish on resource: arn:aws:sns:"
    assert message.count(action) == 1, (
        f"{what}: the message must name the denied action once as {action!r}, got {message!r}"
    )


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A topic policy that explicitly denies sns:Publish to the owner's account refuses the owner's
    own Publish with AuthorizationError and delivers nothing; lifting the Deny restores delivery.

    Reference: https://docs.aws.amazon.com/sns/latest/dg/sns-using-identity-based-policies.html
    Reference: https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic.html
    """
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")

    queue = ctx.unique_name("sim2real-sns-ownerdeny-q-")
    url = sqs.create_queue(QueueName=queue, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=url: sqs.delete_queue(QueueUrl=u),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(
        QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]

    topic = ctx.unique_name("sim2real-sns-ownerdeny-t-")
    topic_arn = sns.create_topic(Name=topic, Tags=[{"Key": "sim2real", "Value": CHECK}])["TopicArn"]
    ctx.on_cleanup(_teardown(lambda a=topic_arn: sns.delete_topic(TopicArn=a), "NotFound"))

    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "sns.amazonaws.com"},
            "Action": "sqs:SendMessage",
            "Resource": queue_arn,
            "Condition": {"ArnEquals": {"aws:SourceArn": topic_arn}},
        }],
    })})
    sub = sns.subscribe(TopicArn=topic_arn, Protocol="sqs", Endpoint=queue_arn,
                        Attributes={"RawMessageDelivery": "true"},
                        ReturnSubscriptionArn=True)["SubscriptionArn"]
    ctx.on_cleanup(_teardown(lambda s=sub: sns.unsubscribe(SubscriptionArn=s), "NotFound"))

    default_policy = sns.get_topic_attributes(TopicArn=topic_arn)["Attributes"]["Policy"]

    before = ctx.unique_name("before-deny-")
    sns.publish(TopicArn=topic_arn, Message=before)
    latency = _await(sqs, url, before)

    deny = json.loads(default_policy)
    deny["Statement"].append({
        "Sid": "OwnerMayNotPublish",
        "Effect": "Deny",
        "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
        "Action": "SNS:Publish",
        "Resource": topic_arn,
    })
    sns.set_topic_attributes(TopicArn=topic_arn, AttributeName="Policy",
                             AttributeValue=json.dumps(deny))

    blocked = ctx.unique_name("while-denied-")
    got = None
    for attempt in range(10):
        try:
            sns.publish(TopicArn=topic_arn, Message=blocked)
        except ClientError as exc:
            got = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
            break
        # A new topic policy applies after a short propagation delay; only a publish accepted
        # before the Deny took effect waits here, and its delivery is drained below.
        time.sleep(min(2 ** attempt, 2))
    assert got is not None, "the owner's Publish was never refused after the Deny was set"
    _assert_explicit_deny(got, "the denied owner Publish")
    _drain(sqs, url)

    refused = ctx.unique_name("refused-")
    again = _refusal(lambda: sns.publish(TopicArn=topic_arn, Message=refused))
    _assert_explicit_deny(again, "a second Publish under the Deny")
    seen = _collect(sqs, url, latency)
    assert refused not in seen, f"a refused Publish reached the queue: {seen!r}"

    still = json.loads(sns.get_topic_attributes(TopicArn=topic_arn)["Attributes"]["Policy"])
    sids = [s.get("Sid") for s in still["Statement"]]
    assert "OwnerMayNotPublish" in sids, f"the Deny statement must read back, got Sids {sids!r}"

    sns.set_topic_attributes(TopicArn=topic_arn, AttributeName="Policy",
                             AttributeValue=default_policy)
    after = ctx.unique_name("after-lift-")
    _publish_with_retry(sns, topic_arn, after)
    # A publish accepted while the Deny was still applying may land late; only it is tolerated.
    _await(sqs, url, after, tolerate="while-denied-")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
