"""topic-delivery-policy-header-content-type-outside-the-topic-level-pair-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "topic-delivery-policy-header-content-type-outside-the-topic-level-pair-rejected"
GROUP = "delivery-policy"
SERVICES = ["sns"]


def _request_policy(content_type: str) -> str:
    """Topic delivery policy JSON naming ``content_type`` as the HTTP/S notification header."""
    return json.dumps({
        "http": {
            "defaultHealthyRetryPolicy": {"minDelayTarget": 3, "maxDelayTarget": 9, "numRetries": 3},
            "defaultRequestPolicy": {"headerContentType": content_type},
        }
    })


def _content_type(sns, arn: str, attribute: str):
    doc = sns.get_topic_attributes(TopicArn=arn)["Attributes"].get(attribute) or "{}"
    return json.loads(doc).get("http", {}).get("defaultRequestPolicy", {}).get("headerContentType")


def _settle(sns, arn: str, attribute: str, want: str, ctx) -> None:
    """Re-read the topic until ``attribute`` names ``want`` as its headerContentType."""
    left = ctx.time_left()
    budget = 60.0 if left is None else max(5.0, min(60.0, left - 30.0))
    stop = time.monotonic() + budget
    value = _content_type(sns, arn, attribute)
    while value != want:
        if time.monotonic() > stop:
            raise AssertionError(f"{attribute} headerContentType is {value!r}, expected {want!r}")
        time.sleep(1.0)
        value = _content_type(sns, arn, attribute)


def _rejection(call) -> tuple[str, str]:
    try:
        result = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the topic accepted a request policy it must refuse: {result!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A topic-level delivery policy accepts only application/json or text/plain as its
    headerContentType: text/html is refused with InvalidParameter and the stored value is kept.

    Reference: https://docs.aws.amazon.com/sns/latest/dg/sns-message-delivery-retries.html
    """
    sns = ctx.client("sns")
    arn = sns.create_topic(
        Name=ctx.unique_name("sim2real-sns-ctype-"),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["TopicArn"]
    ctx.on_cleanup(lambda a=arn: sns.delete_topic(TopicArn=a))

    sns.set_topic_attributes(
        TopicArn=arn, AttributeName="DeliveryPolicy", AttributeValue=_request_policy("application/json")
    )
    _settle(sns, arn, "DeliveryPolicy", "application/json", ctx)

    code, message = _rejection(lambda: sns.set_topic_attributes(
        TopicArn=arn, AttributeName="DeliveryPolicy", AttributeValue=_request_policy("text/html")
    ))
    assert code == "InvalidParameter", f"text/html at topic level was refused as {code!r}: {message!r}"
    assert message == (
        "Invalid parameter: DeliveryPolicy: http.defaultRequestPolicy: Content-Type set at the "
        "Topic DeliveryPolicy level can only be application/json or text/plain."
    ), f"unexpected message for headerContentType text/html: {message!r}"

    kept = _content_type(sns, arn, "DeliveryPolicy")
    assert kept == "application/json", f"the refused content type replaced the stored one: {kept!r}"

    sns.set_topic_attributes(
        TopicArn=arn, AttributeName="DeliveryPolicy", AttributeValue=_request_policy("text/plain")
    )
    _settle(sns, arn, "EffectiveDeliveryPolicy", "text/plain", ctx)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
