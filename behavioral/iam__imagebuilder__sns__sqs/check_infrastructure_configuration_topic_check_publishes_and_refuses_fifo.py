"""infrastructure-configuration-topic-check-publishes-and-refuses-fifo."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "infrastructure-configuration-topic-check-publishes-and-refuses-fifo"
GROUP = "integration"
SERVICES = ["iam", "imagebuilder", "sns", "sqs"]

_ATTRIBUTE = {"Type": "String", "Value": "Validating SNS Topic publish permissions"}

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


def _queue_for(ctx, sqs, sns, name: str) -> tuple[str, str]:
    """A standard topic delivering into a queue that only that topic may send to."""
    queue_url = sqs.create_queue(QueueName=name, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(
        _teardown(
            lambda: sqs.delete_queue(QueueUrl=queue_url), "AWS.SimpleQueueService.NonExistentQueue"
        )
    )
    url_shape = rf"https?://[^/]+/{ctx.account}/{re.escape(name)}"
    assert re.fullmatch(url_shape, queue_url), f"the queue URL reads {queue_url!r}"
    queue_arn = sqs.get_queue_attributes(QueueUrl=queue_url, AttributeNames=["QueueArn"])[
        "Attributes"
    ]["QueueArn"]
    queue_shape = rf"arn:[^:]+:sqs:{re.escape(ctx.region)}:{ctx.account}:{re.escape(name)}"
    assert re.fullmatch(queue_shape, queue_arn), f"the queue ARN reads {queue_arn!r}"
    topic = sns.create_topic(Name=name, Tags=[{"Key": "sim2real", "Value": CHECK}])["TopicArn"]
    ctx.on_cleanup(_teardown(lambda: sns.delete_topic(TopicArn=topic), "NotFound"))
    assert re.fullmatch(_topic_arn(ctx, name), topic), f"the standard topic ARN reads {topic!r}"
    policy = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "sns.amazonaws.com"},
            "Action": "sqs:SendMessage",
            "Resource": queue_arn,
            "Condition": {"ArnEquals": {"aws:SourceArn": topic}},
        }],
    }
    sqs.set_queue_attributes(QueueUrl=queue_url, Attributes={"Policy": json.dumps(policy)})
    sub_arn = sns.subscribe(
        TopicArn=topic, Protocol="sqs", Endpoint=queue_arn, ReturnSubscriptionArn=True
    )["SubscriptionArn"]
    ctx.on_cleanup(_teardown(lambda: sns.unsubscribe(SubscriptionArn=sub_arn), "NotFound"))
    return queue_url, topic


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


def _await_body(ctx, sqs, queue_url: str, wanted: dict, earlier: list[dict]) -> dict:
    """Read the queue until an envelope whose message is ``wanted``; only ``earlier`` bodies,
    repeated by a create retried while the instance profile propagates, may arrive before it.
    """
    for _ in range(12):
        if (ctx.time_left() or 900.0) < 30:
            break
        got = sqs.receive_message(QueueUrl=queue_url, MaxNumberOfMessages=10, WaitTimeSeconds=10)
        found = None
        for message in got.get("Messages", []):
            sqs.delete_message(QueueUrl=queue_url, ReceiptHandle=message["ReceiptHandle"])
            envelope = json.loads(message["Body"])
            body = json.loads(envelope["Message"])
            if body == wanted:
                found = envelope
            else:
                assert body in earlier, f"the topic received an unexpected message {body!r}"
        if found is not None:
            return found
    raise AssertionError(f"no message {wanted!r} reached the subscribed queue within the wait")


def _validation_body(operation: str) -> dict:
    """The test message body the topic check publishes for ``operation``."""
    text = f"EC2 Image Builder: {operation} - Validating caller SNS Topic publish permissions."
    return {"name": text}


def _topic_arn(ctx, topic_name: str) -> str:
    """The full-match pattern of the topic ARN SNS returns for ``topic_name``."""
    return rf"arn:[^:]+:sns:{re.escape(ctx.region)}:{ctx.account}:{re.escape(topic_name)}"


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """Creating or updating an infrastructure configuration publishes a validation message to its
    SNS topic, which a subscribed queue receives, while a FIFO topic is refused.
    """
    sqs = ctx.client("sqs")
    sns = ctx.client("sns")
    iam = ctx.client("iam")
    ib = ctx.client("imagebuilder")
    name = ctx.unique_name("sim2real-ib-topic-check-")

    queue_url, topic = _queue_for(ctx, sqs, sns, name)
    fifo = sns.create_topic(
        Name=f"{name}.fifo",
        Attributes={"FifoTopic": "true"},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["TopicArn"]
    ctx.on_cleanup(_teardown(lambda: sns.delete_topic(TopicArn=fifo), "NotFound"))
    assert re.fullmatch(_topic_arn(ctx, f"{name}.fifo"), fifo), f"the FIFO topic ARN reads {fifo!r}"
    assert fifo.endswith(".fifo"), f"the FIFO topic ARN {fifo!r} does not end in .fifo"
    _instance_profile(ctx, iam, name)

    arn = _create_infra(
        ib, name=name, instanceProfileName=name, snsTopicArn=topic, tags={"sim2real": CHECK}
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

    on_create = _validation_body("CreateInfrastructureConfiguration")
    created = _await_body(ctx, sqs, queue_url, on_create, [])
    assert created.get("TopicArn") == topic, f"the message came from {created.get('TopicArn')!r}"
    attribute = created.get("MessageAttributes", {}).get("EC2ImageBuilder")
    assert attribute == _ATTRIBUTE, f"the create message's EC2ImageBuilder attribute read {attribute!r}"

    ib.update_infrastructure_configuration(
        infrastructureConfigurationArn=arn, instanceProfileName=name, snsTopicArn=topic,
        description="sim2real topic re-validated",
    )
    on_update = _validation_body("UpdateInfrastructureConfiguration")
    updated = _await_body(ctx, sqs, queue_url, on_update, [on_create])
    assert updated.get("TopicArn") == topic, f"the message came from {updated.get('TopicArn')!r}"
    attribute = updated.get("MessageAttributes", {}).get("EC2ImageBuilder")
    assert attribute == _ATTRIBUTE, f"the update message's EC2ImageBuilder attribute read {attribute!r}"

    got = _refusal(
        lambda: ib.update_infrastructure_configuration(
            infrastructureConfigurationArn=arn, instanceProfileName=name, snsTopicArn=fifo
        )
    )
    expected = (
        "InvalidParameterValueException",
        "The value supplied for parameter 'snsTopicArn' is not valid. "
        "snsTopicArn does not match the required pattern",
    )
    assert got == expected, f"an update naming a FIFO topic gave {got!r}, expected {expected!r}"

    stored = ib.get_infrastructure_configuration(infrastructureConfigurationArn=arn)
    kept = stored["infrastructureConfiguration"].get("snsTopicArn")
    assert kept == topic, f"after the refused update the configuration names topic {kept!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
