"""stream-consumer-update-rejected-while-stream-tag-patch-applies."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "stream-consumer-update-rejected-while-stream-tag-patch-applies"
GROUP = "provisioning-type"
SERVICES = ["cloudcontrol", "cloudformation", "kinesis"]

CONSUMER_TYPE = "AWS::Kinesis::StreamConsumer"
STREAM_TYPE = "AWS::Kinesis::Stream"
_REQUEST_WAIT_S = 240.0
_STREAM_WAIT_S = 180.0
_TERMINAL = {"SUCCESS", "FAILED", "CANCEL_COMPLETE"}


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the request was expected to be refused but was accepted: {answer!r}")


def _finish(cc, token):
    """Poll a Cloud Control request token until its OperationStatus is terminal."""
    stop = time.monotonic() + _REQUEST_WAIT_S
    while True:
        event = cc.get_resource_request_status(RequestToken=token)["ProgressEvent"]
        if event["OperationStatus"] in _TERMINAL:
            return event
        if time.monotonic() > stop:
            raise AssertionError(f"request still {event['OperationStatus']!r}: {event!r}")
        time.sleep(2.0)


def _drop_stream(kinesis, name):
    try:
        kinesis.delete_stream(StreamName=name, EnforceConsumerDeletion=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    kinesis.get_waiter("stream_not_exists").wait(
        StreamName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )


def _drop_consumer(kinesis, consumer_arn):
    """Deregister the consumer, then wait until Kinesis no longer describes it."""
    try:
        kinesis.deregister_stream_consumer(ConsumerARN=consumer_arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    stop = time.monotonic() + _STREAM_WAIT_S
    while True:
        try:
            kinesis.describe_stream_consumer(ConsumerARN=consumer_arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > stop:
            raise AssertionError(f"consumer still described {_STREAM_WAIT_S}s after deregistering")
        time.sleep(2.0)


def _tag_map(entries):
    return {t["Key"]: t["Value"] for t in entries}


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """An IMMUTABLE StreamConsumer is created through Cloud Control but refuses UpdateResource
    with UnsupportedActionException, leaving Kinesis untouched; the same tag patch on its
    FULLY_MUTABLE stream applies.

    Reference: https://docs.aws.amazon.com/cloudcontrolapi/latest/userguide/resource-types.html
    Reference: https://docs.aws.amazon.com/cloudcontrolapi/latest/userguide/supported-resources.html
    """
    cc = ctx.client("cloudcontrol")
    cfn = ctx.client("cloudformation")
    kinesis = ctx.client("kinesis")

    consumer_info = cfn.describe_type(Type="RESOURCE", TypeName=CONSUMER_TYPE)
    assert consumer_info["ProvisioningType"] == "IMMUTABLE", (
        f"the registry reports {CONSUMER_TYPE} as {consumer_info['ProvisioningType']!r}, "
        f"expected IMMUTABLE"
    )
    consumer_handlers = set(json.loads(consumer_info["Schema"])["handlers"])
    assert consumer_handlers == {"create", "read", "delete", "list"}, (
        f"{CONSUMER_TYPE} schema declares handlers {sorted(consumer_handlers)!r}, "
        f"expected create, read, delete and list only"
    )
    stream_info = cfn.describe_type(Type="RESOURCE", TypeName=STREAM_TYPE)
    assert stream_info["ProvisioningType"] == "FULLY_MUTABLE", (
        f"the registry reports {STREAM_TYPE} as {stream_info['ProvisioningType']!r}, "
        f"expected FULLY_MUTABLE"
    )

    stream_name = ctx.unique_name("sim2real-xsvc-ccks-")
    kinesis.create_stream(
        StreamName=stream_name,
        ShardCount=1,
        StreamModeDetails={"StreamMode": "PROVISIONED"},
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(lambda: _drop_stream(kinesis, stream_name))
    kinesis.get_waiter("stream_exists").wait(
        StreamName=stream_name, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )
    stream_arn = kinesis.describe_stream_summary(StreamName=stream_name)[
        "StreamDescriptionSummary"
    ]["StreamARN"]

    consumer_name = ctx.unique_name("sim2real-xsvc-ccks-c-")
    started = cc.create_resource(
        TypeName=CONSUMER_TYPE,
        DesiredState=json.dumps({"ConsumerName": consumer_name, "StreamARN": stream_arn}),
    )["ProgressEvent"]
    created = _finish(cc, started["RequestToken"])
    assert created["OperationStatus"] == "SUCCESS", (
        f"creating {CONSUMER_TYPE} through Cloud Control ended {created!r}"
    )
    consumer_arn = created["Identifier"]
    ctx.on_cleanup(lambda arn=consumer_arn: _drop_consumer(kinesis, arn))

    described = kinesis.describe_stream_consumer(ConsumerARN=consumer_arn)[
        "ConsumerDescription"
    ]
    assert (described["ConsumerName"], described["StreamARN"]) == (consumer_name, stream_arn), (
        f"Kinesis describes the consumer as {described['ConsumerName']!r} on "
        f"{described['StreamARN']!r}, expected {consumer_name!r} on the check's stream"
    )

    # The whole Tags list is written, so the stream keeps its sim2real tag.
    tag_list = [{"Key": "sim2real", "Value": CHECK}, {"Key": "phase", "Value": "patched"}]
    patch = json.dumps([{"op": "add", "path": "/Tags", "value": tag_list}])
    code, message = _refusal(
        lambda: cc.update_resource(
            TypeName=CONSUMER_TYPE, Identifier=consumer_arn, PatchDocument=patch
        )
    )
    assert (code, message) == (
        "UnsupportedActionException",
        f"Resource type {CONSUMER_TYPE} does not support UPDATE action",
    ), f"UpdateResource on the consumer answered {code!r}: {message!r}"

    consumer_tags = _tag_map(
        kinesis.list_tags_for_resource(ResourceARN=consumer_arn).get("Tags", [])
    )
    assert "phase" not in consumer_tags, (
        f"the refused patch still tagged the consumer: {consumer_tags!r}"
    )
    after = kinesis.describe_stream_consumer(ConsumerARN=consumer_arn)["ConsumerDescription"]
    assert after["ConsumerName"] == consumer_name, (
        f"the consumer is named {after['ConsumerName']!r} after the refused patch"
    )

    applied = _finish(
        cc,
        cc.update_resource(
            TypeName=STREAM_TYPE, Identifier=stream_name, PatchDocument=patch
        )["ProgressEvent"]["RequestToken"],
    )
    assert applied["OperationStatus"] == "SUCCESS", (
        f"the same tag patch on {STREAM_TYPE} ended {applied!r}"
    )
    stream_tags = _tag_map(kinesis.list_tags_for_stream(StreamName=stream_name)["Tags"])
    assert stream_tags.get("phase") == "patched", (
        f"Kinesis lists stream tags {stream_tags!r} after the accepted patch, "
        f"expected phase=patched"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
