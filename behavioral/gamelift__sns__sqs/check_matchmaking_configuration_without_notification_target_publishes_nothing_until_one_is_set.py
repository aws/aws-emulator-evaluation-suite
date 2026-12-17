"""matchmaking-configuration-without-notification-target-publishes-nothing-until-one-is-set."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "matchmaking-configuration-without-notification-target-publishes-nothing-until-one-is-set"
GROUP = "eventing"
SERVICES = ["gamelift", "sns", "sqs"]

ONE_PLAYER = {
    "name": "single-seat",
    "ruleLanguageVersion": "1.0",
    "teams": [{"name": "seat", "minPlayers": 1, "maxPlayers": 1}],
}
TERMINAL = ("COMPLETED", "FAILED", "TIMED_OUT", "CANCELLED")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises unless the code means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _budget_s(ctx, want: float) -> float:
    left = ctx.time_left()
    left = 900.0 if left is None else left
    return max(5.0, min(want, left - 30.0))


def _drain(sqs, q_url: str) -> list:
    """Every matchmaking event readable on the queue now, deleted as it is read."""
    events = []
    for msg in sqs.receive_message(QueueUrl=q_url, MaxNumberOfMessages=10,
                                   WaitTimeSeconds=1).get("Messages", []):
        sqs.delete_message(QueueUrl=q_url, ReceiptHandle=msg["ReceiptHandle"])
        events.append(json.loads(msg["Body"]))
    return events


def _names(event: dict) -> list:
    return event.get("resources") or []


def _start(ctx, gl, config: str, label: str) -> str:
    ticket = ctx.unique_name(f"sim2real-{label}")[:128]
    gl.start_matchmaking(TicketId=ticket, ConfigurationName=config,
                         Players=[{"PlayerId": f"{label}-seat"}])
    ctx.on_cleanup(_teardown(lambda: gl.stop_matchmaking(TicketId=ticket),
                             "NotFoundException", "InvalidRequestException"))
    return ticket


def _status(ctx, gl, ticket: str) -> str:
    """The ticket's terminal status, polled."""
    deadline = time.monotonic() + _budget_s(ctx, 120)
    while True:
        status = gl.describe_matchmaking(TicketIds=[ticket])["TicketList"][0]["Status"]
        if status in TERMINAL:
            return status
        assert time.monotonic() < deadline, f"ticket still {status!r} after its wait"
        time.sleep(1)


def _configuration(ctx, gl, name: str, rule_set: str, target: str | None) -> str:
    extra = {"NotificationTarget": target} if target else {}
    arn = gl.create_matchmaking_configuration(
        Name=name, RuleSetName=rule_set, RequestTimeoutSeconds=120, AcceptanceRequired=False,
        FlexMatchMode="STANDALONE", Tags=[{"Key": "sim2real", "Value": CHECK}], **extra,
    )["Configuration"]["ConfigurationArn"]
    ctx.on_cleanup(_teardown(lambda: gl.delete_matchmaking_configuration(Name=name),
                             "NotFoundException"))
    return arn


@tags("axis:negative-delivery", "cap:c1", "cap:c4", "concern:eventing",
      "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A matchmaking configuration with no NotificationTarget publishes nothing for tickets it
    matches while its twin's events reach the topic, and once the topic is set its tickets' do too.

    Reference: https://docs.aws.amazon.com/gameliftservers/latest/apireference/API_UpdateMatchmakingConfiguration.html
    Reference: https://docs.aws.amazon.com/gameliftservers/latest/flexmatchguide/match-notification.html
    """
    gl = ctx.client("gamelift")
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")
    base = ctx.unique_name("sim2real-xsvc-mmtw")[:90]
    wired, bare = f"{base}-wired", f"{base}-bare"
    family = f"arn:aws:gamelift:{ctx.region}:{ctx.account}:matchmakingconfiguration/{base}-*"

    q_url = sqs.create_queue(QueueName=base[:80], tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=q_url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    q_arn = sqs.get_queue_attributes(QueueUrl=q_url,
                                     AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    topic = sns.create_topic(Name=base, Tags=[{"Key": "sim2real", "Value": CHECK}])["TopicArn"]
    ctx.on_cleanup(_teardown(lambda: sns.delete_topic(TopicArn=topic), "NotFound"))
    # Both configurations may publish, so only the missing target can keep one silent.
    sns.set_topic_attributes(TopicArn=topic, AttributeName="Policy", AttributeValue=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "gamelift.amazonaws.com"},
                       "Action": "SNS:Publish", "Resource": topic,
                       "Condition": {"ArnLike": {"aws:SourceArn": family}}}],
    }))
    sqs.set_queue_attributes(QueueUrl=q_url, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "sns.amazonaws.com"},
                       "Action": "sqs:SendMessage", "Resource": q_arn,
                       "Condition": {"ArnEquals": {"aws:SourceArn": topic}}}],
    })})
    sub = sns.subscribe(TopicArn=topic, Protocol="sqs", Endpoint=q_arn,
                        Attributes={"RawMessageDelivery": "true"},
                        ReturnSubscriptionArn=True)["SubscriptionArn"]
    ctx.on_cleanup(_teardown(lambda: sns.unsubscribe(SubscriptionArn=sub), "NotFound"))

    gl.create_matchmaking_rule_set(Name=base, RuleSetBody=json.dumps(ONE_PLAYER),
                                   Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: gl.delete_matchmaking_rule_set(Name=base),
                             "NotFoundException"))
    wired_arn = _configuration(ctx, gl, wired, base, topic)
    bare_arn = _configuration(ctx, gl, bare, base, None)
    shown = gl.describe_matchmaking_configurations(Names=[bare])["Configurations"]
    assert [c.get("NotificationTarget") or "" for c in shown] == [""], (
        f"the bare configuration must store no NotificationTarget; got "
        f"{[c.get('NotificationTarget') for c in shown]!r}")

    # Both twins match a ticket in the same instant; only the wired one may be heard.
    started = time.monotonic()
    _start(ctx, gl, wired, "wired")
    silent = _start(ctx, gl, bare, "bare")
    seen: list = []
    deadline = time.monotonic() + _budget_s(ctx, 180)
    while not any(e["detail"].get("type") == "MatchmakingSucceeded" and _names(e) == [wired_arn]
                  for e in seen):
        assert time.monotonic() < deadline, (
            f"the wired configuration's MatchmakingSucceeded never arrived; seen "
            f"{[(e['detail'].get('type'), _names(e)) for e in seen]!r}")
        seen.extend(_drain(sqs, q_url))
    latency = time.monotonic() - started
    assert _status(ctx, gl, silent) == "COMPLETED", "the bare twin must still match its ticket"
    window = max(10.0, 3 * latency)
    deadline = time.monotonic() + window
    while time.monotonic() < deadline:
        seen.extend(_drain(sqs, q_url))
    from_bare = [e["detail"].get("type") for e in seen if _names(e) == [bare_arn]]
    assert from_bare == [], (
        f"a configuration without a NotificationTarget must publish nothing; within "
        f"{window:.0f}s its events {from_bare!r} reached the topic")

    updated = gl.update_matchmaking_configuration(Name=bare, NotificationTarget=topic)
    assert updated["Configuration"].get("NotificationTarget") == topic, (
        f"the update must store the topic as NotificationTarget; got "
        f"{updated['Configuration'].get('NotificationTarget')!r}")
    # The matchmaker picks the new target up eventually: start tickets until one is heard.
    heard: list = []
    for attempt in range(5):
        _start(ctx, gl, bare, f"retarget{attempt}")
        deadline = time.monotonic() + min(30.0, _budget_s(ctx, 30))
        while not heard and time.monotonic() < deadline:
            heard = [e for e in _drain(sqs, q_url)
                     if _names(e) == [bare_arn] and e["detail"].get("type") == "MatchmakingSucceeded"]
        if heard:
            break
    assert heard, "after NotificationTarget was set, no ticket of the configuration was heard"
    assert heard[0].get("detail-type") == "GameLift Matchmaking Event", (
        f"the delivered event must be a 'GameLift Matchmaking Event'; got "
        f"{heard[0].get('detail-type')!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
