"""fifo-topic-lambda-subscription-rejected."""
from __future__ import annotations

import io
import json
import time
import uuid
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "fifo-topic-lambda-subscription-rejected"
GROUP = "fifo-subscriptions"
SERVICES = ["lambda", "sns", "sqs"]

_HANDLER = "def handler(event, context):\n    return {'handled': len(event.get('Records', []))}\n"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises, naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _zip_source() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", _HANDLER)
    return buf.getvalue()


def _make_function(ctx, label: str) -> str:
    """A function with an execution role of its own; the function is deleted before the role."""
    iam, lam = ctx.client("iam"), ctx.client("lambda")
    role = ctx.unique_name(f"sim2real-xsvc-{label}-role-")[:64]
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    name = ctx.unique_name(f"sim2real-xsvc-{label}-fn-")[:64]
    code = _zip_source()
    for attempt in range(10):
        try:
            fn_arn = lam.create_function(
                FunctionName=name, Runtime="python3.13", Role=role_arn, Handler="index.handler",
                Code={"ZipFile": code}, Timeout=10, Tags={"sim2real": CHECK},
            )["FunctionArn"]
            break
        except ClientError as exc:
            # A freshly created role is not yet assumable by Lambda; nothing to poll for it.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )
    return fn_arn


def _make_topic(ctx, sns, fifo: bool) -> str:
    name = ctx.unique_name("sim2real-xsvc-fifolam-")
    attrs = {}
    if fifo:
        name += ".fifo"
        attrs = {"FifoTopic": "true", "ContentBasedDeduplication": "false"}
    arn = sns.create_topic(Name=name, Attributes=attrs,
                           Tags=[{"Key": "sim2real", "Value": CHECK}])["TopicArn"]
    ctx.on_cleanup(_teardown(lambda: sns.delete_topic(TopicArn=arn), "NotFound"))
    return arn


def _subscriptions(sns, topic_arn: str) -> list[dict]:
    pages = sns.get_paginator("list_subscriptions_by_topic").paginate(TopicArn=topic_arn)
    return [s for page in pages for s in page["Subscriptions"]]


@tags("axis:rejection", "cap:c1", "concern:eventing", "concern:negative-classes",
      "plane:control")
def run(ctx) -> None:
    """A FIFO topic refuses a Lambda subscription and keeps none, while it accepts and delivers to
    a FIFO queue and a standard topic accepts the very same function as a subscriber.
    """
    sns, sqs = ctx.client("sns"), ctx.client("sqs")
    fn_arn = _make_function(ctx, "fifolam")
    fifo_topic = _make_topic(ctx, sns, fifo=True)
    std_topic = _make_topic(ctx, sns, fifo=False)

    got = _refusal(lambda: sns.subscribe(TopicArn=fifo_topic, Protocol="lambda",
                                         Endpoint=fn_arn, ReturnSubscriptionArn=True))
    want = ("InvalidParameter", "Invalid parameter: Invalid protocol type: lambda")
    assert got == want, f"subscribing a function to a FIFO topic answered {got!r}, expected {want!r}"

    leaked = [s for s in _subscriptions(sns, fifo_topic) if s["Protocol"] == "lambda"]
    assert leaked == [], f"the refused subscribe still left lambda subscriptions: {leaked!r}"

    # The legal neighbour: the same function on a standard topic.
    std_sub = sns.subscribe(TopicArn=std_topic, Protocol="lambda", Endpoint=fn_arn,
                            ReturnSubscriptionArn=True)["SubscriptionArn"]
    ctx.on_cleanup(_teardown(lambda: sns.unsubscribe(SubscriptionArn=std_sub), "NotFound"))
    std_attrs = sns.get_subscription_attributes(SubscriptionArn=std_sub)["Attributes"]
    seen = (std_attrs.get("Protocol"), std_attrs.get("Endpoint"), std_attrs.get("TopicArn"))
    assert seen == ("lambda", fn_arn, std_topic), (
        f"the standard-topic lambda subscription reads {seen!r} (protocol, endpoint, topic)"
    )

    # The FIFO topic still takes a FIFO queue and delivers to it.
    qname = ctx.unique_name("sim2real-xsvc-fifolam-q-") + ".fifo"
    qurl = sqs.create_queue(QueueName=qname, Attributes={"FifoQueue": "true"},
                            tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=qurl),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    qarn = sqs.get_queue_attributes(QueueUrl=qurl, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    policy = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "sns.amazonaws.com"},
                       "Action": "sqs:SendMessage", "Resource": qarn,
                       "Condition": {"ArnEquals": {"aws:SourceArn": fifo_topic}}}],
    }
    sqs.set_queue_attributes(QueueUrl=qurl, Attributes={"Policy": json.dumps(policy)})
    q_sub = sns.subscribe(TopicArn=fifo_topic, Protocol="sqs", Endpoint=qarn,
                          ReturnSubscriptionArn=True)["SubscriptionArn"]
    ctx.on_cleanup(_teardown(lambda: sns.unsubscribe(SubscriptionArn=q_sub), "NotFound"))

    payload = f"fifo-control-{uuid.uuid4()}"
    sns.publish(TopicArn=fifo_topic, Message=payload, MessageGroupId="control",
                MessageDeduplicationId=str(uuid.uuid4()))
    bodies = []
    deadline = time.monotonic() + 90
    while not bodies and time.monotonic() < deadline:
        for m in sqs.receive_message(QueueUrl=qurl, MaxNumberOfMessages=10,
                                     WaitTimeSeconds=10).get("Messages", []):
            bodies.append(json.loads(m["Body"]).get("Message"))
    assert bodies == [payload], f"the FIFO queue received {bodies!r}, expected [{payload!r}]"

    protocols = sorted(s["Protocol"] for s in _subscriptions(sns, fifo_topic))
    assert protocols == ["sqs"], f"the FIFO topic lists subscriptions of protocols {protocols!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
