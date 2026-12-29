"""game-session-queue-describe-returns-every-create-member."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "game-session-queue-describe-returns-every-create-member"
GROUP = "state"
SERVICES = ["gamelift"]

_LATENCY = [
    {"MaximumIndividualPlayerLatencyMilliseconds": 80, "PolicyDurationSeconds": 20},
    {"MaximumIndividualPlayerLatencyMilliseconds": 160, "PolicyDurationSeconds": 40},
    {"MaximumIndividualPlayerLatencyMilliseconds": 300},
]
_PRIORITY_ORDER = ["COST", "LOCATION", "DESTINATION", "LATENCY"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _queue_by_name(gl, name: str) -> dict:
    found = gl.describe_game_session_queues(Names=[name])["GameSessionQueues"]
    assert len(found) == 1, f"describe of queue by its name returned {len(found)} queues"
    return found[0]


def _members(queue: dict) -> dict:
    keep = (
        "Name", "TimeoutInSeconds", "Destinations", "PlayerLatencyPolicies",
        "PriorityConfiguration", "FilterConfiguration", "CustomEventData", "NotificationTarget",
    )
    return {k: queue.get(k) for k in keep}


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DescribeGameSessionQueues, by name and by ARN, returns each member CreateGameSessionQueue
    set with the value it was given: destinations, latency policies, priority, filter, event data.

    Reference: https://docs.aws.amazon.com/gameliftservers/latest/apireference/API_CreateGameSessionQueue.html
    """
    gl = ctx.client("gamelift")
    sns = ctx.client("sns")
    tag = [{"Key": "sim2real", "Value": CHECK}]
    alias_name = ctx.unique_name("sim2real-gsqalias-")
    queue_name = ctx.unique_name("sim2real-gsqfull-")
    topic_name = ctx.unique_name("sim2real-gsqtopic-")

    topic_arn = sns.create_topic(Name=topic_name, Tags=tag)["TopicArn"]
    ctx.on_cleanup(_teardown(lambda t=topic_arn: sns.delete_topic(TopicArn=t), "NotFound"))
    assert re.fullmatch(
        rf"arn:[^:]+:sns:{re.escape(ctx.region)}:{ctx.account}:{re.escape(topic_name)}", topic_arn
    ), f"topic ARN has an unexpected form: {topic_arn!r}"

    alias = gl.create_alias(
        Name=alias_name,
        RoutingStrategy={"Type": "TERMINAL", "Message": "closed for maintenance"},
        Tags=tag,
    )["Alias"]
    ctx.on_cleanup(_teardown(lambda a=alias["AliasId"]: gl.delete_alias(AliasId=a), "NotFoundException"))
    alias_arn = alias["AliasArn"]
    assert re.fullmatch(
        rf"arn:[^:]+:gamelift:{re.escape(ctx.region)}::alias/alias-[a-z0-9-]+", alias_arn
    ), f"alias ARN has an unexpected form: {alias_arn!r}"

    sent = {
        "Name": queue_name,
        "TimeoutInSeconds": 120,
        "Destinations": [{"DestinationArn": alias_arn}],
        "PlayerLatencyPolicies": _LATENCY,
        "PriorityConfiguration": {
            "PriorityOrder": _PRIORITY_ORDER,
            "LocationOrder": [ctx.region],
        },
        "FilterConfiguration": {"AllowedLocations": [ctx.region]},
        "CustomEventData": "tier=gold;mode=ranked",
        "NotificationTarget": topic_arn,
    }
    created = gl.create_game_session_queue(**sent, Tags=tag)["GameSessionQueue"]
    ctx.on_cleanup(
        _teardown(lambda n=queue_name: gl.delete_game_session_queue(Name=n), "NotFoundException")
    )
    queue_arn = created["GameSessionQueueArn"]
    assert re.fullmatch(
        rf"arn:[^:]+:gamelift:{re.escape(ctx.region)}:{ctx.account}:gamesessionqueue/{re.escape(queue_name)}",
        queue_arn,
    ), f"queue ARN has an unexpected form: {queue_arn!r}"

    by_name = _queue_by_name(gl, queue_name)
    for member, value in sent.items():
        assert by_name.get(member) == value, (
            f"describe by name returned {member}={by_name.get(member)!r}, the create sent {value!r}"
        )
    assert by_name["GameSessionQueueArn"] == queue_arn, (
        f"describe by name returned ARN {by_name['GameSessionQueueArn']!r}, create returned {queue_arn!r}"
    )

    by_arn = _queue_by_name(gl, queue_arn)
    assert _members(by_arn) == _members(by_name), (
        f"describe by ARN returned {_members(by_arn)!r}, by name {_members(by_name)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
