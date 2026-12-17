"""streaming-configuration-unencrypted-stream-rejected."""
from __future__ import annotations

import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "streaming-configuration-unencrypted-stream-rejected"
GROUP = "streaming"
SERVICES = ["chime-sdk-messaging"]

# Chime SDK messaging is served from us-east-1 (not the region), and a streaming
# destination must be a Kinesis stream in the Region of its AppInstance.
_REGION = "us-east-1"
# The documented minimum for a messaging stream destination.
_SHARDS = 2


def _teardown(undo, *not_found):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn, **kwargs):
    """(code, message) of the AWS error *fn* raises; a success fails the check."""
    try:
        result = fn(**kwargs)
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    result.pop("ResponseMetadata", None)
    raise AssertionError(
        f"{fn.__name__} was accepted, expected a refusal; it answered keys {sorted(result)!r}"
    )


def _stream_status(kinesis, name):
    return kinesis.describe_stream_summary(StreamName=name)["StreamDescriptionSummary"]


def _until_active(kinesis, name, *, budget_s=180.0):
    deadline = time.monotonic() + budget_s
    while True:
        summary = _stream_status(kinesis, name)
        if summary["StreamStatus"] == "ACTIVE":
            return summary
        if time.monotonic() > deadline:
            raise AssertionError(
                f"stream stayed {summary['StreamStatus']!r} for {budget_s}s, expected 'ACTIVE'"
            )
        time.sleep(2)


def _shape(value):
    """A value as a message may show it: identifiers by count or kind, never verbatim."""
    if isinstance(value, list):
        return f"{len(value)} item(s) {[v if isinstance(v, tuple) else 'an ARN' for v in value]!r}"
    if isinstance(value, str):
        return "an ARN"
    return repr(value)


def _until(read, want, what, *, budget_s=60.0):
    """Poll *read* until it returns *want*; raise naming the last value otherwise."""
    deadline = time.monotonic() + budget_s
    while True:
        got = read()
        if got == want:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: expected {_shape(want)}, last read {_shape(got)}")
        time.sleep(1)


def _delete_stream(kinesis, name, *, budget_s=120.0):
    kinesis.delete_stream(StreamName=name, EnforceConsumerDeletion=True)
    kinesis.get_waiter("stream_not_exists").wait(
        StreamName=name, WaiterConfig={"Delay": 2, "MaxAttempts": int(budget_s / 2)}
    )


def _schedule_key_deletion_checked(kms, **kwargs) -> None:
    """ScheduleKeyDeletion; its invalid-state refusal counts as done only for a key DescribeKey
    reads as pending deletion, and any other state, or a failed read, raises the refusal."""
    try:
        kms.schedule_key_deletion(**kwargs)
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") != "KMSInvalidStateException":
            raise
        try:
            state = kms.describe_key(KeyId=kwargs["KeyId"])["KeyMetadata"]["KeyState"]
        except Exception:
            raise exc
        if state not in ("PendingDeletion", "PendingReplicaDeletion"):
            raise


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """PutMessagingStreamingConfigurations refuses a Kinesis stream without server-side encryption
    as BadRequestException naming the stream and stores nothing; once the same stream is
    encrypted the identical request is stored, read back exactly, and deletes to an empty list."""
    identity = ctx.client("chime-sdk-identity", region=_REGION)
    messaging = ctx.client("chime-sdk-messaging", region=_REGION)
    kinesis = ctx.client("kinesis", region=_REGION)
    kms = ctx.client("kms", region=_REGION)

    # The check's own key encrypts the stream. Its cleanup is registered first, so it runs last:
    # after the stream's own cleanup has waited the stream out of existence, the key is
    # scheduled for deletion at the 7-day minimum.
    key_id = kms.create_key(
        Description="sim2real streaming-configuration stream key",
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]["KeyId"]
    ctx.on_cleanup(_teardown(
        lambda: _schedule_key_deletion_checked(kms, KeyId=key_id, PendingWindowInDays=7), "NotFoundException"))

    app_instance = identity.create_app_instance(
        Name=ctx.unique_name("sim2real-behav-stai-"), ClientRequestToken=uuid.uuid4().hex,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["AppInstanceArn"]
    ctx.on_cleanup(lambda: identity.delete_app_instance(AppInstanceArn=app_instance))

    # A messaging destination's name must start with chime-messaging-.
    stream = ctx.unique_name("chime-messaging-sim2real-")[:128]
    kinesis.create_stream(
        StreamName=stream, ShardCount=_SHARDS, StreamModeDetails={"StreamMode": "PROVISIONED"},
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_teardown(lambda: _delete_stream(kinesis, stream),
                             "ResourceNotFoundException"))
    summary = _until_active(kinesis, stream)
    stream_arn = summary["StreamARN"]
    assert summary.get("EncryptionType", "NONE") == "NONE", (
        f"a new stream reported encryption {summary.get('EncryptionType')!r}, expected 'NONE'"
    )

    configs = [
        {"DataType": kind, "ResourceArn": stream_arn} for kind in ("Channel", "ChannelMessage")
    ]
    both = [("Channel", True), ("ChannelMessage", True)]

    def _view(entries):
        """(data type, points at this stream) per entry, sorted: no ARN reaches a message."""
        return sorted((c.get("DataType"), c.get("ResourceArn") == stream_arn) for c in entries)

    def stored():
        return _view(messaging.get_messaging_streaming_configurations(
            AppInstanceArn=app_instance
        )["StreamingConfigurations"])

    assert stored() == [], "a new AppInstance already carries a streaming configuration"

    refused = _refusal(messaging.put_messaging_streaming_configurations,
                       AppInstanceArn=app_instance, StreamingConfigurations=configs)
    code, message = refused[0], refused[1] or ""
    assert code == "BadRequestException", (
        f"streaming to an unencrypted stream returned code {code!r}, expected 'BadRequestException'"
    )
    assert message.startswith("Kinesis stream ") and message.endswith(
        " does not have SSE enabled."
    ), "the refusal message does not read 'Kinesis stream <name> does not have SSE enabled.'"
    assert stream in message, "the refusal message does not name the stream it refused"
    left = stored()
    assert left == [], f"the refused request stored {len(left)} configuration(s), expected 0"

    kinesis.start_stream_encryption(
        StreamName=stream, EncryptionType="KMS", KeyId=key_id
    )
    encrypted = _until_active(kinesis, stream)
    assert encrypted["EncryptionType"] == "KMS", (
        f"the stream reports encryption {encrypted['EncryptionType']!r}, expected 'KMS'"
    )

    accepted = messaging.put_messaging_streaming_configurations(
        AppInstanceArn=app_instance, StreamingConfigurations=configs
    )["StreamingConfigurations"]
    ctx.on_cleanup(lambda: messaging.delete_messaging_streaming_configurations(
        AppInstanceArn=app_instance
    ))
    assert _view(accepted) == both, (
        f"PutMessagingStreamingConfigurations answered {_view(accepted)!r}, expected {both!r}"
    )
    _until(stored, both, "GetMessagingStreamingConfigurations after the accepted put")

    messaging.delete_messaging_streaming_configurations(AppInstanceArn=app_instance)
    _until(stored, [], "GetMessagingStreamingConfigurations after the delete")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
