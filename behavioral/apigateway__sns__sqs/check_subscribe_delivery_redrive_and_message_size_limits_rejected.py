"""subscribe-delivery-redrive-and-message-size-limits-rejected."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "subscribe-delivery-redrive-and-message-size-limits-rejected"
GROUP = "subscription-validation"
SERVICES = ["apigateway", "sns", "sqs"]

_GONE_QUEUE = ("AWS.SimpleQueueService.NonExistentQueue", "QueueDoesNotExist")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises on anything but the resource's not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused(fn):
    """``(code, message)`` of the refusal ``fn`` raises; an acceptance raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected InvalidParameter, but the call was accepted: {result!r}")


def _subscriptions(sns, topic: str) -> list:
    pages = sns.get_paginator("list_subscriptions_by_topic").paginate(TopicArn=topic)
    return [s for p in pages for s in p["Subscriptions"]]


def _iam_only_endpoint(ctx, apigw, name: str) -> str:
    """A REST API stage whose only method needs SigV4, so an unsigned request is refused."""
    api = apigw.create_rest_api(name=name, tags={"sim2real": CHECK},
                                endpointConfiguration={"types": ["REGIONAL"]})["id"]
    ctx.on_cleanup(_teardown(lambda a=api: apigw.delete_rest_api(restApiId=a), "NotFoundException"))
    root = next(r["id"] for r in apigw.get_resources(restApiId=api)["items"] if r["path"] == "/")
    apigw.put_method(restApiId=api, resourceId=root, httpMethod="POST", authorizationType="AWS_IAM")
    apigw.put_integration(restApiId=api, resourceId=root, httpMethod="POST", type="MOCK",
                          requestTemplates={"application/json": '{"statusCode": 200}'})
    apigw.put_method_response(restApiId=api, resourceId=root, httpMethod="POST", statusCode="200")
    apigw.put_integration_response(restApiId=api, resourceId=root, httpMethod="POST",
                                   statusCode="200", responseTemplates={"application/json": ""})
    apigw.create_deployment(restApiId=api, stageName="hook")
    url = ctx.api_url(api, "hook")
    assert url.startswith("https://"), f"stage URL {url!r} is not https"
    return url


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Subscribe refuses a zero https receive rate, an other-Region dead-letter queue and https on a
    topic over 256 KiB with exact InvalidParameter reasons, and accepts each legal neighbour,
    including a FIFO dead-letter queue for a standard queue subscription.
    """
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")
    apigw = ctx.client("apigateway")
    account = ctx.client("sts").get_caller_identity()["Account"]
    # Region-pinned: only a refused ARN names this Region, so it stays foreign to the target's.
    other_region = "us-west-2" if ctx.region == "us-east-1" else "us-east-1"
    labels = [{"Key": "sim2real", "Value": CHECK}]
    base = ctx.unique_name("sim2real-sdr-")

    endpoint = _iam_only_endpoint(ctx, apigw, base)

    queue_url = sqs.create_queue(QueueName=base + "-q", tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=queue_url: sqs.delete_queue(QueueUrl=u), *_GONE_QUEUE))
    dlq_url = sqs.create_queue(QueueName=base + "-dlq.fifo", tags={"sim2real": CHECK},
                               Attributes={"FifoQueue": "true"})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=dlq_url: sqs.delete_queue(QueueUrl=u), *_GONE_QUEUE))
    queue_arn = f"arn:aws:sqs:{ctx.region}:{account}:{base}-q"
    dlq_arn = f"arn:aws:sqs:{ctx.region}:{account}:{base}-dlq.fifo"
    read = sqs.get_queue_attributes(QueueUrl=dlq_url, AttributeNames=["QueueArn", "FifoQueue"])
    assert read["Attributes"] == {"QueueArn": dlq_arn, "FifoQueue": "true"}, f"DLQ read {read!r}"

    at_limit = sns.create_topic(Name=base + "-at", Tags=labels,
                                Attributes={"MaximumMessageSize": "262144"})["TopicArn"]
    ctx.on_cleanup(_teardown(lambda a=at_limit: sns.delete_topic(TopicArn=a), "NotFound"))
    assert at_limit == f"arn:aws:sns:{ctx.region}:{account}:{base}-at", f"TopicArn {at_limit!r}"
    over = sns.create_topic(Name=base + "-over", Tags=labels,
                            Attributes={"MaximumMessageSize": "262145"})["TopicArn"]
    ctx.on_cleanup(_teardown(lambda a=over: sns.delete_topic(TopicArn=a), "NotFound"))
    assert over == f"arn:aws:sns:{ctx.region}:{account}:{base}-over", f"TopicArn {over!r}"
    size = sns.get_topic_attributes(TopicArn=over)["Attributes"].get("MaximumMessageSize")
    assert size == "262145", f"MaximumMessageSize read back {size!r}"

    # https on a topic above 256 KiB is refused; sqs on the same topic is accepted.
    got = _refused(lambda: sns.subscribe(TopicArn=over, Protocol="https", Endpoint=endpoint,
                                         ReturnSubscriptionArn=True))
    assert got == ("InvalidParameter", "Invalid parameter: MaximumMessageSize greater than 262144 "
                   "bytes is not supported for the following protocol: [https]"), (
        f"https on a 262145-byte topic gave {got!r}"
    )
    assert _subscriptions(sns, over) == [], "the refused https Subscribe left a subscription"
    big_sub = sns.subscribe(TopicArn=over, Protocol="sqs", Endpoint=queue_arn,
                            ReturnSubscriptionArn=True)["SubscriptionArn"]
    ctx.on_cleanup(_teardown(lambda a=big_sub: sns.unsubscribe(SubscriptionArn=a), "NotFound"))
    assert big_sub.startswith(over + ":") and len(big_sub) == len(over) + 37, f"ARN {big_sub!r}"

    # DeliveryPolicy throttle: 0 receives per second is refused, 1 is accepted.
    def throttle(rate: int) -> dict:
        return {"DeliveryPolicy": json.dumps({"throttlePolicy": {"maxReceivesPerSecond": rate}})}

    got = _refused(lambda: sns.subscribe(TopicArn=at_limit, Protocol="https", Endpoint=endpoint,
                                         Attributes=throttle(0), ReturnSubscriptionArn=True))
    assert got == ("InvalidParameter", "Invalid parameter: Attributes Reason: DeliveryPolicy: "
                   "throttlePolicy.maxReceivesPerSecond must be >= 1"), (
        f"maxReceivesPerSecond 0 gave {got!r}"
    )
    assert _subscriptions(sns, at_limit) == [], "the refused throttle Subscribe left a subscription"

    # RedrivePolicy: a dead-letter queue ARN in another Region is refused.
    foreign_dlq = f"arn:aws:sqs:{other_region}:{account}:{base}-dlq.fifo"
    got = _refused(lambda: sns.subscribe(
        TopicArn=at_limit, Protocol="sqs", Endpoint=queue_arn, ReturnSubscriptionArn=True,
        Attributes={"RedrivePolicy": json.dumps({"deadLetterTargetArn": foreign_dlq})}))
    assert got == ("InvalidParameter", "Invalid parameter: Attributes Reason: RedrivePolicy: "
                   "deadLetterTargetArn must be in the same region as the subscription"), (
        f"an other-Region dead-letter queue gave {got!r}"
    )
    assert _subscriptions(sns, at_limit) == [], "the refused redrive Subscribe left a subscription"

    https_sub = sns.subscribe(TopicArn=at_limit, Protocol="https", Endpoint=endpoint,
                              Attributes=throttle(1), ReturnSubscriptionArn=True)["SubscriptionArn"]
    assert https_sub.startswith(at_limit + ":") and len(https_sub) == len(at_limit) + 37, (
        f"https SubscriptionArn {https_sub!r}"
    )
    https_attrs = sns.get_subscription_attributes(SubscriptionArn=https_sub)["Attributes"]
    assert https_attrs.get("PendingConfirmation") == "true", f"https subscription {https_attrs!r}"
    rate = json.loads(https_attrs.get("DeliveryPolicy") or "{}").get("throttlePolicy")
    assert rate == {"maxReceivesPerSecond": 1}, f"DeliveryPolicy throttlePolicy read back {rate!r}"

    # The same-Region FIFO dead-letter queue is accepted for a standard queue subscription.
    sqs_sub = sns.subscribe(
        TopicArn=at_limit, Protocol="sqs", Endpoint=queue_arn, ReturnSubscriptionArn=True,
        Attributes={"RedrivePolicy": json.dumps({"deadLetterTargetArn": dlq_arn})})["SubscriptionArn"]
    ctx.on_cleanup(_teardown(lambda a=sqs_sub: sns.unsubscribe(SubscriptionArn=a), "NotFound"))
    assert sqs_sub.startswith(at_limit + ":") and len(sqs_sub) == len(at_limit) + 37, (
        f"sqs SubscriptionArn {sqs_sub!r}"
    )
    redrive = sns.get_subscription_attributes(SubscriptionArn=sqs_sub)["Attributes"].get("RedrivePolicy")
    assert json.loads(redrive or "{}") == {"deadLetterTargetArn": dlq_arn}, (
        f"RedrivePolicy read back {redrive!r}"
    )
    listed = sorted((s["Protocol"], s["Endpoint"]) for s in _subscriptions(sns, at_limit))
    assert listed == sorted([("https", endpoint), ("sqs", queue_arn)]), f"topic lists {listed!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
