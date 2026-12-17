"""matchmaking-configuration-notification-target-receives-the-ticket-success-event."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "matchmaking-configuration-notification-target-receives-the-ticket-success-event"
GROUP = "eventing"
SERVICES = ["gamelift", "sns", "sqs"]

SOLO_RULES = {
    "name": "solo",
    "ruleLanguageVersion": "1.0",
    "teams": [{"name": "only", "minPlayers": 1, "maxPlayers": 1}],
}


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


def _events_for(sqs, q_url: str, ticket: str) -> list:
    """Matchmaking events naming ``ticket`` that are readable on the queue now."""
    found = []
    for msg in sqs.receive_message(QueueUrl=q_url, MaxNumberOfMessages=10,
                                   WaitTimeSeconds=2).get("Messages", []):
        sqs.delete_message(QueueUrl=q_url, ReceiptHandle=msg["ReceiptHandle"])
        event = json.loads(msg["Body"])
        tickets = (event.get("detail") or {}).get("tickets") or []
        if any(t.get("ticketId") == ticket for t in tickets):
            found.append(event)
    return found


def _settings(cfg: dict) -> dict:
    keys = ("Name", "Description", "RuleSetName", "NotificationTarget", "RequestTimeoutSeconds",
            "AcceptanceRequired", "FlexMatchMode", "CustomEventData", "AdditionalPlayerCount")
    return {k: cfg.get(k) for k in keys}


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:eventing", "concern:representation",
      "dp:api", "plane:data", "plane:control")
def run(ctx) -> None:
    """CreateMatchmakingConfiguration returns and stores the requested settings, and a ticket
    it matches publishes MatchmakingSucceeded, carrying the configuration's custom event data,
    to the configuration's SNS topic.

    Reference: https://docs.aws.amazon.com/gameliftservers/latest/apireference/API_CreateMatchmakingConfiguration.html
    Reference: https://docs.aws.amazon.com/gameliftservers/latest/flexmatchguide/match-notification.html
    Reference: https://docs.aws.amazon.com/gameliftservers/latest/flexmatchguide/match-events.html
    """
    gl = ctx.client("gamelift")
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")
    name = ctx.unique_name("sim2real-xsvc-mm")[:100]
    config_arn = f"arn:aws:gamelift:{ctx.region}:{ctx.account}:matchmakingconfiguration/{name}"

    q_url = sqs.create_queue(QueueName=name[:80], tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=q_url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    q_arn = sqs.get_queue_attributes(QueueUrl=q_url,
                                     AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    topic = sns.create_topic(Name=name, Tags=[{"Key": "sim2real", "Value": CHECK}])["TopicArn"]
    ctx.on_cleanup(_teardown(lambda: sns.delete_topic(TopicArn=topic), "NotFound"))
    sns.set_topic_attributes(TopicArn=topic, AttributeName="Policy", AttributeValue=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "gamelift.amazonaws.com"},
                       "Action": "SNS:Publish", "Resource": topic,
                       "Condition": {"ArnLike": {"aws:SourceArn": config_arn}}}],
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

    gl.create_matchmaking_rule_set(Name=name, RuleSetBody=json.dumps(SOLO_RULES),
                                   Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: gl.delete_matchmaking_rule_set(Name=name),
                             "NotFoundException"))

    marker = f"lobby-{name[-12:]}"
    wanted = {
        "Name": name, "Description": "solo queue for notification delivery",
        "RuleSetName": name, "NotificationTarget": topic, "RequestTimeoutSeconds": 120,
        "AcceptanceRequired": False, "FlexMatchMode": "STANDALONE", "CustomEventData": marker,
        "AdditionalPlayerCount": 0,
    }
    created = gl.create_matchmaking_configuration(
        **wanted, Tags=[{"Key": "sim2real", "Value": CHECK}])["Configuration"]
    ctx.on_cleanup(_teardown(lambda: gl.delete_matchmaking_configuration(Name=name),
                             "NotFoundException"))
    assert _settings(created) == wanted, (
        f"the created configuration must carry exactly the requested settings {wanted!r}; "
        f"got {_settings(created)!r}")
    assert created.get("ConfigurationArn") == config_arn, (
        f"ConfigurationArn must be {config_arn!r}, got {created.get('ConfigurationArn')!r}")

    stored = gl.describe_matchmaking_configurations(Names=[name])["Configurations"]
    assert [_settings(c) for c in stored] == [wanted], (
        f"DescribeMatchmakingConfigurations must return the one stored configuration "
        f"{wanted!r}; got {[_settings(c) for c in stored]!r}")

    ticket = ctx.unique_name("sim2real-ticket")[:128]
    gl.start_matchmaking(TicketId=ticket, ConfigurationName=name,
                         Players=[{"PlayerId": "player-one"}])
    ctx.on_cleanup(_teardown(lambda: gl.stop_matchmaking(TicketId=ticket),
                             "NotFoundException", "InvalidRequestException"))

    events: list = []
    deadline = time.monotonic() + _budget_s(ctx, 180)
    while not any(e["detail"].get("type") == "MatchmakingSucceeded" for e in events):
        assert time.monotonic() < deadline, (
            f"no MatchmakingSucceeded event for the ticket reached the topic's queue; event types "
            f"seen: {[e['detail'].get('type') for e in events]!r}")
        events.extend(_events_for(sqs, q_url, ticket))

    done = next(e for e in events if e["detail"].get("type") == "MatchmakingSucceeded")
    assert (done.get("source"), done.get("detail-type")) == (
            "aws.gamelift", "GameLift Matchmaking Event"), (
        f"the event must come from aws.gamelift as a 'GameLift Matchmaking Event'; got "
        f"{(done.get('source'), done.get('detail-type'))!r}")
    assert done["detail"].get("customEventData") == marker, (
        f"every event of the configuration carries its CustomEventData {marker!r}; got "
        f"{done['detail'].get('customEventData')!r}")
    assert done.get("resources") == [config_arn], (
        f"the event's resources must name the configuration {config_arn!r}; got "
        f"{done.get('resources')!r}")
    players = [p.get("playerId") for t in done["detail"]["tickets"] for p in t.get("players", [])]
    assert players == ["player-one"], f"the matched ticket must hold player-one; got {players!r}"

    status = gl.describe_matchmaking(TicketIds=[ticket])["TicketList"][0]["Status"]
    assert status == "COMPLETED", (
        f"the ticket whose success event was delivered must read COMPLETED, got {status!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
