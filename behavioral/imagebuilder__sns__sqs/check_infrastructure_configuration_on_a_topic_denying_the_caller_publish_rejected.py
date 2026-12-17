"""infrastructure-configuration-on-a-topic-denying-the-caller-publish-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "infrastructure-configuration-on-a-topic-denying-the-caller-publish-rejected"
GROUP = "notification-topic"
SERVICES = ["imagebuilder", "sns", "sqs"]

_VALIDATION = {"name": "EC2 Image Builder: CreateInfrastructureConfiguration - Validating caller"
                       " SNS Topic publish permissions."}


def _teardown(undo, *not_found: str):
    """Run ``undo``; only the named not-found codes count as already deleted, anything else raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused(fn) -> tuple[str, str]:
    """``(code, message)`` of the refusal ``fn`` meets; if AWS accepts the call, the check fails."""
    try:
        accepted = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but was accepted: {accepted!r}")


def _instance_profile(ctx, iam) -> str:
    """An instance profile holding an EC2-trusted role with no permissions; deletes registered."""
    name = ctx.unique_name("sim2real-xsvc-ibdeny-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                    Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.create_instance_profile(InstanceProfileName=name, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: iam.delete_instance_profile(InstanceProfileName=name),
                             "NoSuchEntity"))
    iam.add_role_to_instance_profile(InstanceProfileName=name, RoleName=name)
    ctx.on_cleanup(_teardown(
        lambda: iam.remove_role_from_instance_profile(InstanceProfileName=name, RoleName=name),
        "NoSuchEntity"))
    return name


def _arn(service: str, ctx, resource: str) -> str:
    """The pattern of an ARN of ``service`` in this run's Region and account ending in ``resource``."""
    return rf"arn:(aws[a-z-]*):{service}:{re.escape(ctx.region)}:{ctx.account}:{resource}"


def _create(ctx, ib, name: str, profile: str, topic: str) -> str:
    """Create infrastructure configuration ``name`` notifying ``topic``; its delete is registered."""
    arn = ib.create_infrastructure_configuration(
        name=name, instanceProfileName=profile, snsTopicArn=topic,
        clientToken=ctx.unique_name("tok-"), tags={"sim2real": CHECK},
    )["infrastructureConfigurationArn"]
    ctx.on_cleanup(_teardown(
        lambda: ib.delete_infrastructure_configuration(infrastructureConfigurationArn=arn),
        "ResourceNotFoundException"))
    assert re.fullmatch(_arn("imagebuilder", ctx, "infrastructure-configuration/"
                             + re.escape(name.lower())), arn), (
        f"the configuration {name!r} was created as {arn!r}")
    return arn


def _accepted(fn) -> str:
    """``fn()`` retried while a new instance profile is not yet visible to Image Builder."""
    for attempt in range(8):
        try:
            return fn()
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidParameterValueException" or "nstanceProfile" not in err[
                    "Message"] or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))
    raise AssertionError("unreachable: the retry loop returns or raises")


def _configs_named(ib, name: str) -> list[str]:
    """ARNs of the infrastructure configurations called ``name``, over every page."""
    arns: list[str] = []
    token = None
    while True:
        extra = {"nextToken": token} if token else {}
        page = ib.list_infrastructure_configurations(
            filters=[{"name": "name", "values": [name]}], **extra)
        arns += [c["arn"] for c in page["infrastructureConfigurationSummaryList"]
                 if c["name"] == name]
        token = page.get("nextToken")
        if not token:
            return arns


def _until_validated(sqs, url: str, budget_s: float) -> None:
    """Return once the create's validation message reaches the queue; messages read are deleted."""
    deadline = time.monotonic() + budget_s
    seen: list = []
    while True:
        for msg in sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10,
                                       WaitTimeSeconds=5).get("Messages", []):
            sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
            text = json.loads(msg["Body"]).get("Message", "")
            try:
                body = json.loads(text)
            except ValueError:
                body = text
            seen.append(body)
            if body == _VALIDATION:
                return
        if time.monotonic() > deadline:
            raise AssertionError(f"no validation message arrived in {budget_s}s; saw {seen!r}")


def _until_publish_is(sns, topic: str, denied: bool) -> None:
    """Return once the caller's own Publish to ``topic`` is denied, or allowed, as ``denied`` says."""
    for attempt in range(10):
        try:
            sns.publish(TopicArn=topic, Message="policy-probe")
            if not denied:
                return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AuthorizationError":
                raise
            if denied:
                return
        time.sleep(min(2 ** attempt, 10))
    raise AssertionError(f"the topic policy never took effect for the caller (denied={denied})")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:eventing", "plane:control")
def run(ctx) -> None:
    """Image Builder checks a topic by publishing to it as the caller: with the topic policy denying
    the caller's Publish, an infrastructure configuration naming it is refused with SNS's denial and
    stores nothing; with the deny lifted, the identical request is accepted and its message arrives.

    Reference: https://docs.aws.amazon.com/imagebuilder/latest/userguide/integ-sns.html
    """
    ib, sns, sqs = ctx.client("imagebuilder"), ctx.client("sns"), ctx.client("sqs")
    profile = _instance_profile(ctx, ctx.client("iam"))
    topic_name = ctx.unique_name("sim2real-xsvc-ibdeny-")
    topic = sns.create_topic(Name=topic_name,
                             Tags=[{"Key": "sim2real", "Value": CHECK}])["TopicArn"]
    ctx.on_cleanup(lambda: sns.delete_topic(TopicArn=topic))
    topic_shape = re.fullmatch(_arn("sns", ctx, re.escape(topic_name)), topic)
    assert topic_shape, f"the created topic has ARN {topic!r}"
    queue_name = ctx.unique_name("sim2real-xsvc-ibdeny-")
    url = sqs.create_queue(QueueName=queue_name, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    assert re.fullmatch(rf"https?://[^/]+/{ctx.account}/{re.escape(queue_name)}", url), (
        f"the created queue has URL {url!r}")
    queue_arn = sqs.get_queue_attributes(
        QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    assert re.fullmatch(_arn("sqs", ctx, re.escape(queue_name)), queue_arn), (
        f"the created queue has ARN {queue_arn!r}")
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "sns.amazonaws.com"},
            "Action": "sqs:SendMessage", "Resource": queue_arn,
            "Condition": {"ArnEquals": {"aws:SourceArn": topic}}}]})})
    sub = sns.subscribe(TopicArn=topic, Protocol="sqs", Endpoint=queue_arn,
                        ReturnSubscriptionArn=True)["SubscriptionArn"]
    ctx.on_cleanup(_teardown(lambda: sns.unsubscribe(SubscriptionArn=sub), "NotFound"))
    assert re.fullmatch(rf"{re.escape(topic)}:[0-9a-f]{{8}}(-[0-9a-f]{{4}}){{3}}-[0-9a-f]{{12}}",
                        sub), f"the queue's subscription has ARN {sub!r}"
    left = ctx.time_left()
    wait_s = 120.0 if left is None else max(20.0, min(120.0, left / 5))

    _accepted(lambda: _create(ctx, ib, ctx.unique_name("sim2real-xsvc-ibok-"), profile, topic))
    _until_validated(sqs, url, wait_s)

    allowing = sns.get_topic_attributes(TopicArn=topic)["Attributes"]["Policy"]
    partition = topic_shape.group(1)
    denying = json.loads(allowing)
    denying["Statement"].append({
        "Sid": "DenyPublishFromThisAccount", "Effect": "Deny",
        "Principal": {"AWS": f"arn:{partition}:iam::{ctx.account}:root"},
        "Action": "SNS:Publish", "Resource": topic})
    sns.set_topic_attributes(TopicArn=topic, AttributeName="Policy",
                             AttributeValue=json.dumps(denying))
    _until_publish_is(sns, topic, denied=True)

    caller = ctx.client("sts").get_caller_identity()["Arn"]
    name = ctx.unique_name("sim2real-xsvc-ibdenied-")
    got = _refused(lambda: _create(ctx, ib, name, profile, topic))
    assert got == ("InvalidParameterValueException", (
        "The value supplied for parameter 'snsTopicArn' is not valid. User: "
        f"{caller} is not authorized to perform: SNS:Publish on resource: {topic} with an explicit"
        " deny in a resource-based policy")), f"a topic denying the caller was refused with {got!r}"
    listed = _configs_named(ib, name)
    assert listed == [], (
        f"the refused request still stored {len(listed)} configuration(s)")

    sns.set_topic_attributes(TopicArn=topic, AttributeName="Policy", AttributeValue=allowing)
    _until_publish_is(sns, topic, denied=False)
    arn = _create(ctx, ib, name, profile, topic)
    _until_validated(sqs, url, wait_s)
    held = ib.get_infrastructure_configuration(
        infrastructureConfigurationArn=arn)["infrastructureConfiguration"]
    assert held.get("snsTopicArn") == topic, (
        f"the accepted configuration stores topic {held.get('snsTopicArn')!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
