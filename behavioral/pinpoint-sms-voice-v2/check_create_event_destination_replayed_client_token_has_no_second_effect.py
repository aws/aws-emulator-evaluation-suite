"""create-event-destination-replayed-client-token-has-no-second-effect."""
from __future__ import annotations

import re
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-event-destination-replayed-client-token-has-no-second-effect"
GROUP = "idempotency"
SERVICES = ["pinpoint-sms-voice-v2", "sns"]


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _destinations(sms, config_set: str) -> list[dict]:
    sets = sms.describe_configuration_sets(ConfigurationSetNames=[config_set])["ConfigurationSets"]
    assert len(sets) == 1, f"describing one configuration set returned {len(sets)}"
    return sets[0]["EventDestinations"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Repeating CreateEventDestination with the same client token and parameters returns the
    first call's destination again and leaves exactly one destination on the configuration set.

    Reference: https://docs.aws.amazon.com/pinpoint/latest/apireference_smsvoicev2/API_CreateEventDestination.html
    """
    sms = ctx.client("pinpoint-sms-voice-v2")
    sns = ctx.client("sns")
    config_set = ctx.unique_name("sim2real-behav-cs-")
    topic_arn = sns.create_topic(
        Name=ctx.unique_name("sim2real-behav-edtopic-"),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["TopicArn"]
    ctx.on_cleanup(_teardown(lambda: sns.delete_topic(TopicArn=topic_arn), "NotFound"))
    assert re.match(rf"^arn:aws[a-z-]*:sns:{ctx.region}:{ctx.account}:sim2real-behav-edtopic-",
                    topic_arn), f"CreateTopic returned an ARN of shape {topic_arn!r}"

    cs_arn = sms.create_configuration_set(ConfigurationSetName=config_set,
                                          Tags=[{"Key": "sim2real", "Value": CHECK}])[
        "ConfigurationSetArn"]
    ctx.on_cleanup(_teardown(
        lambda: sms.delete_configuration_set(ConfigurationSetName=config_set),
        "ResourceNotFoundException"))
    cs_re = rf"^arn:aws[a-z-]*:sms-voice:{ctx.region}:{ctx.account}:configuration-set/{config_set}$"
    assert re.match(cs_re, cs_arn), f"CreateConfigurationSet returned an ARN of shape {cs_arn!r}"

    dest_name = ctx.unique_name("sim2real-ed-")
    token = str(uuid.uuid4())
    request = {
        "ConfigurationSetName": config_set,
        "EventDestinationName": dest_name,
        "MatchingEventTypes": ["TEXT_DELIVERED", "TEXT_BLOCKED"],
        "SnsDestination": {"TopicArn": topic_arn},
        "ClientToken": token,
    }
    first = sms.create_event_destination(**request)
    assert first["EventDestination"]["EventDestinationName"] == dest_name, (
        f"first create named {first['EventDestination']['EventDestinationName']!r}"
    )
    second = sms.create_event_destination(**request)

    first_dest = first["EventDestination"]
    second_dest = second["EventDestination"]
    assert second_dest == first_dest, (
        f"the replay returned {second_dest!r}, the first call returned {first_dest!r}"
    )
    assert (second["ConfigurationSetName"], second["ConfigurationSetArn"]) == (config_set, cs_arn), (
        f"the replay named configuration set {second['ConfigurationSetName']!r}"
    )

    stored = _destinations(sms, config_set)
    names = [d["EventDestinationName"] for d in stored]
    assert names == [dest_name], f"after the replay the set holds destinations {names!r}"
    got = stored[0]
    assert sorted(got["MatchingEventTypes"]) == ["TEXT_BLOCKED", "TEXT_DELIVERED"], (
        f"stored event types are {got['MatchingEventTypes']!r}"
    )
    assert got["SnsDestination"]["TopicArn"] == topic_arn, "stored destination names another topic"
    assert got["Enabled"] is True, f"a new destination reads Enabled={got['Enabled']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
