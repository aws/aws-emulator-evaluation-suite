"""stream-arn-from-other-region-endpoint-and-unresolvable-key-ids-rejected."""
from __future__ import annotations

import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "stream-arn-from-other-region-endpoint-and-unresolvable-key-ids-rejected"
GROUP = "validation"
SERVICES = ["kinesis"]

_STREAM_ARN = r"^arn:(aws[a-z-]*):kinesis:[a-z0-9-]+:\d{12}:stream/[A-Za-z0-9_.-]+$"
_CONSUMER_ARN = (
    r"^arn:aws[a-z-]*:kinesis:[a-z0-9-]+:\d{12}:stream/[A-Za-z0-9_.-]+"
    r"/consumer/[A-Za-z0-9_.-]+:\d+$"
)
_KEY_ARN = (
    r"^arn:aws[a-z-]*:kms:[a-z0-9-]+:\d{12}:key/"
    r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"
)


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises with what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _budget(ctx, floor_s: float = 30.0) -> float:
    """A poll deadline: what the runner leaves, less room for cleanup, never under the floor."""
    left = ctx.time_left()
    return max(floor_s, (left if left is not None else 240.0) - 60.0)


def _until(read, done, what: str, budget_s: float):
    """Poll ``read()`` until ``done(value)``; raises naming ``what`` when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached after {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _consumer_names(kin, arn: str) -> set[str]:
    names: set[str] = set()
    for page in kin.get_paginator("list_stream_consumers").paginate(StreamARN=arn):
        names.update(c["ConsumerName"] for c in page.get("Consumers", []))
    return names


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Another Region's endpoint refuses PutResourcePolicy and RegisterStreamConsumer for a stream
    ARN, and StartStreamEncryption refuses unresolvable key ids, leaving nothing on the stream;
    the home endpoint then accepts both calls and the stream's own key by alias and by ARN.
    """
    kin = ctx.client("kinesis")
    kms = ctx.client("kms")
    # Any Region other than the stream's own.
    other = "us-east-1" if ctx.region != "us-east-1" else "us-west-2"
    far = ctx.client("kinesis", region=other)

    stream = ctx.unique_name("sim2real-farregion-")
    consumer = ctx.unique_name("sim2real-farcons-")
    alias = f"alias/{ctx.unique_name('sim2real-farkey-')}"

    key_arn = kms.create_key(
        Description=f"sim2real-{CHECK}", Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]["Arn"]
    assert re.fullmatch(_KEY_ARN, key_arn), f"KMS key Arn has an unexpected shape: {key_arn!r}"
    # Runs last: the stream's teardown below waits until the stream is gone.
    ctx.on_cleanup(_teardown(
        lambda: kms.schedule_key_deletion(KeyId=key_arn, PendingWindowInDays=7),
        "NotFoundException",
    ))
    kms.create_alias(AliasName=alias, TargetKeyId=key_arn)
    ctx.on_cleanup(_teardown(lambda: kms.delete_alias(AliasName=alias), "NotFoundException"))

    def delete_stream_and_wait() -> None:
        kin.delete_stream(StreamName=stream, EnforceConsumerDeletion=True)
        kin.get_waiter("stream_not_exists").wait(
            StreamName=stream, WaiterConfig={"Delay": 2, "MaxAttempts": 150}
        )

    kin.create_stream(StreamName=stream, ShardCount=1, Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(delete_stream_and_wait, "ResourceNotFoundException"))
    summary = _until(
        lambda: kin.describe_stream_summary(StreamName=stream)["StreamDescriptionSummary"],
        lambda s: s["StreamStatus"] == "ACTIVE", "stream ACTIVE", _budget(ctx),
    )
    arn = summary["StreamARN"]
    shape = re.fullmatch(_STREAM_ARN, arn)
    assert shape, f"StreamARN has an unexpected shape: {arn!r}"
    partition = shape.group(1)
    policy = json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:{partition}:iam::{ctx.account}:root"},
            "Action": ["kinesis:DescribeStreamSummary"],
            "Resource": arn,
        }],
    })
    mismatch = f"The region specified in the ARN '{arn}' does not match the endpoint region"

    got = _refusal(lambda: far.put_resource_policy(ResourceARN=arn, Policy=policy))
    assert got == ("InvalidArgumentException", mismatch), (
        f"PutResourcePolicy at the other Region's endpoint answered {got!r}"
    )
    # A target that wrongly registers the consumer has made one; deregister it either way.
    ctx.on_cleanup(_teardown(
        lambda: kin.deregister_stream_consumer(StreamARN=arn, ConsumerName=consumer),
        "ResourceNotFoundException",
    ))
    got = _refusal(lambda: far.register_stream_consumer(StreamARN=arn, ConsumerName=consumer))
    assert got == ("InvalidArgumentException", mismatch), (
        f"RegisterStreamConsumer at the other Region's endpoint answered {got!r}"
    )

    foreign_key = f"arn:{partition}:kms:{other}:{ctx.account}:key/{uuid.uuid4()}"
    got = _refusal(lambda: kin.start_stream_encryption(
        StreamName=stream, EncryptionType="KMS", KeyId=foreign_key
    ))
    # The message names the Region of the key ARN, not the endpoint's.
    assert got == ("KMSNotFoundException", f"Invalid arn {other}"), (
        f"StartStreamEncryption with a key ARN in another Region answered {got!r}"
    )
    got = _refusal(lambda: kin.start_stream_encryption(
        StreamName=stream, EncryptionType="KMS", KeyId="aws/kinesis"
    ))
    assert got == ("KMSNotFoundException", "Invalid keyId 'aws/kinesis'"), (
        f"StartStreamEncryption with an alias name lacking 'alias/' answered {got!r}"
    )

    after = kin.describe_stream_summary(StreamName=stream)["StreamDescriptionSummary"]
    assert (after["StreamStatus"], after.get("EncryptionType")) == ("ACTIVE", "NONE"), (
        f"after refused encryption requests the stream reads "
        f"{after['StreamStatus']!r} with EncryptionType {after.get('EncryptionType')!r}"
    )
    stored = kin.get_resource_policy(ResourceARN=arn)["Policy"]
    assert stored == "{}", f"the refused PutResourcePolicy left a policy: {stored!r}"
    assert consumer not in _consumer_names(kin, arn), (
        "the refused RegisterStreamConsumer left a consumer on the stream"
    )

    # The legal neighbours: the own key by alias name with its prefix, then by key ARN at home.
    for key_id in (alias, key_arn):
        kin.start_stream_encryption(StreamName=stream, EncryptionType="KMS", KeyId=key_id)
        _until(
            lambda: kin.describe_stream_summary(StreamName=stream)["StreamDescriptionSummary"],
            lambda s, k=key_id: (s["StreamStatus"], s.get("EncryptionType"), s.get("KeyId"))
            == ("ACTIVE", "KMS", k),
            "stream ACTIVE with EncryptionType KMS and the KeyId sent", _budget(ctx),
        )

    kin.put_resource_policy(ResourceARN=arn, Policy=policy)
    stored = json.loads(kin.get_resource_policy(ResourceARN=arn)["Policy"])
    # The one-action list is stored as a bare string; the other members as sent.
    sent = {**json.loads(policy)["Statement"][0], "Action": "kinesis:DescribeStreamSummary"}
    graded = [
        {k: s.get(k) for k in ("Effect", "Principal", "Action", "Resource")}
        for s in stored.get("Statement", [])
    ]
    if graded != [sent]:
        shown = repr(graded).replace(arn, "<stream-arn>").replace(ctx.account, "<account>")
        raise AssertionError(
            f"the home endpoint stored statement(s) {shown}, expected exactly one with Effect "
            "Allow, Principal the account root, Action 'kinesis:DescribeStreamSummary' and "
            "Resource the stream ARN"
        )
    made = kin.register_stream_consumer(StreamARN=arn, ConsumerName=consumer)["Consumer"]
    assert re.fullmatch(_CONSUMER_ARN, made["ConsumerARN"]), (
        f"ConsumerARN has an unexpected shape: {made['ConsumerARN']!r}"
    )
    status = _until(
        lambda: kin.describe_stream_consumer(ConsumerARN=made["ConsumerARN"])[
            "ConsumerDescription"]["ConsumerStatus"],
        lambda s: s == "ACTIVE", "consumer ACTIVE", _budget(ctx),
    )
    assert status == "ACTIVE", f"the consumer registered at the home endpoint is {status!r}"
    assert consumer in _consumer_names(kin, arn), (
        "the consumer registered at the home endpoint is missing from ListStreamConsumers"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
