"""create-event-destination-client-token-reused-for-other-request-rejected."""
from __future__ import annotations

import re
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-event-destination-client-token-reused-for-other-request-rejected"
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


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _names(sms, config_set: str) -> list[str]:
    sets = sms.describe_configuration_sets(ConfigurationSetNames=[config_set])["ConfigurationSets"]
    assert len(sets) == 1, f"describing one configuration set returned {len(sets)}"
    return sorted(d["EventDestinationName"] for d in sets[0]["EventDestinations"])


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A client token already spent on one CreateEventDestination is refused for a request naming
    another destination, which is not created; the same request under a fresh token succeeds.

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

    first_name = ctx.unique_name("sim2real-ed-a-")
    other_name = ctx.unique_name("sim2real-ed-b-")
    token = str(uuid.uuid4())

    def create(dest: str, client_token: str):
        return sms.create_event_destination(
            ConfigurationSetName=config_set, EventDestinationName=dest,
            MatchingEventTypes=["TEXT_DELIVERED"], SnsDestination={"TopicArn": topic_arn},
            ClientToken=client_token,
        )

    control = create(first_name, token)
    assert control["EventDestination"]["EventDestinationName"] == first_name, (
        f"the control create named {control['EventDestination']['EventDestinationName']!r}"
    )

    got = _refusal(lambda: create(other_name, token))
    assert got == ("ConflictException", "Token used for different request"), (
        f"reusing a token for another destination gave {got!r}"
    )
    after = _names(sms, config_set)
    assert after == [first_name], f"after the refusal the set holds destinations {after!r}"

    fresh = create(other_name, str(uuid.uuid4()))
    assert fresh["EventDestination"]["EventDestinationName"] == other_name, (
        f"the fresh-token create named {fresh['EventDestination']['EventDestinationName']!r}"
    )
    final = _names(sms, config_set)
    assert final == sorted([first_name, other_name]), (
        f"after the fresh-token create the set holds {final!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
