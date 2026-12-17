"""infrastructure-configuration-sns-topic-follows-updates."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "infrastructure-configuration-sns-topic-follows-updates"
GROUP = "integration"
SERVICES = ["iam", "imagebuilder", "sns"]

_EC2_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "ec2.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
})


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(call) -> tuple[str, str]:
    """``(code, message)`` of the error ``call`` raises; a call that succeeds fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request was expected to be refused but succeeded: {answer!r}")


def _instance_profile(ctx, iam, name: str) -> None:
    """A role EC2 may assume, inside an instance profile of the same name."""
    iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=_EC2_TRUST, Tags=[{"Key": "sim2real", "Value": CHECK}]
    )
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.create_instance_profile(InstanceProfileName=name, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(
        _teardown(lambda: iam.delete_instance_profile(InstanceProfileName=name), "NoSuchEntity")
    )
    iam.add_role_to_instance_profile(InstanceProfileName=name, RoleName=name)
    ctx.on_cleanup(
        _teardown(
            lambda: iam.remove_role_from_instance_profile(InstanceProfileName=name, RoleName=name),
            "NoSuchEntity",
        )
    )


def _create_infra(ib, **kwargs) -> str:
    """Create the configuration, waiting out the instance profile becoming visible to the service."""
    for attempt in range(10):
        try:
            return ib.create_infrastructure_configuration(**kwargs)["infrastructureConfigurationArn"]
        except ClientError as exc:
            message = exc.response["Error"].get("Message", "")
            if attempt == 9 or "instanceProfileName" not in message:
                raise
        time.sleep(min(2 ** attempt, 15))
    raise AssertionError("unreachable")


def _topic_arn(ctx, topic_name: str) -> str:
    """The full-match pattern of the standard topic ARN SNS returns for ``topic_name``."""
    return rf"arn:[^:]+:sns:{re.escape(ctx.region)}:{ctx.account}:{re.escape(topic_name)}"


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An infrastructure configuration's SNS topic reads back as set, follows an update to another
    topic, and an update naming a topic that does not exist is refused and leaves it unchanged.
    """
    sns = ctx.client("sns")
    iam = ctx.client("iam")
    ib = ctx.client("imagebuilder")
    name = ctx.unique_name("sim2real-ib-notify-")

    first = sns.create_topic(Name=f"{name}-a", Tags=[{"Key": "sim2real", "Value": CHECK}])["TopicArn"]
    ctx.on_cleanup(_teardown(lambda: sns.delete_topic(TopicArn=first), "NotFound"))
    assert re.fullmatch(_topic_arn(ctx, f"{name}-a"), first), f"the first topic ARN reads {first!r}"
    second = sns.create_topic(Name=f"{name}-b", Tags=[{"Key": "sim2real", "Value": CHECK}])["TopicArn"]
    ctx.on_cleanup(_teardown(lambda: sns.delete_topic(TopicArn=second), "NotFound"))
    assert re.fullmatch(_topic_arn(ctx, f"{name}-b"), second), f"the second topic ARN reads {second!r}"
    assert first != second, "two topics created under different names share one ARN"
    never_created = f"arn:aws:sns:{ctx.region}:{ctx.account}:{name}-never"

    _instance_profile(ctx, iam, name)
    arn = _create_infra(
        ib,
        name=name,
        instanceProfileName=name,
        snsTopicArn=first,
        terminateInstanceOnFailure=True,
        tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(
        _teardown(
            lambda: ib.delete_infrastructure_configuration(infrastructureConfigurationArn=arn),
            "ResourceNotFoundException",
        )
    )
    shape = (
        rf"arn:[^:]+:imagebuilder:{re.escape(ctx.region)}:{ctx.account}"
        rf":infrastructure-configuration/{re.escape(name.lower())}"
    )
    assert re.fullmatch(shape, arn), f"the infrastructure configuration ARN reads {arn!r}"

    stored = ib.get_infrastructure_configuration(infrastructureConfigurationArn=arn)
    topic = stored["infrastructureConfiguration"].get("snsTopicArn")
    assert topic == first, f"the configuration read back topic {topic!r}, expected the one it was given"

    ib.update_infrastructure_configuration(
        infrastructureConfigurationArn=arn, instanceProfileName=name, snsTopicArn=second
    )
    moved = ib.get_infrastructure_configuration(infrastructureConfigurationArn=arn)
    topic = moved["infrastructureConfiguration"].get("snsTopicArn")
    assert topic == second, f"after the update the topic read {topic!r}, expected the second topic"

    got = _refusal(
        lambda: ib.update_infrastructure_configuration(
            infrastructureConfigurationArn=arn, instanceProfileName=name, snsTopicArn=never_created
        )
    )
    expected = (
        "InvalidParameterValueException",
        "The value supplied for parameter 'snsTopicArn' is not valid. Topic does not exist",
    )
    assert got == expected, f"an update naming an absent topic gave {got!r}, expected {expected!r}"

    after = ib.get_infrastructure_configuration(infrastructureConfigurationArn=arn)
    topic = after["infrastructureConfiguration"].get("snsTopicArn")
    assert topic == second, f"the refused update still changed the topic to {topic!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
