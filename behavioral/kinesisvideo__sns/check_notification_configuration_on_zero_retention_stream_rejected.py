"""notification-configuration-on-zero-retention-stream-rejected."""
from __future__ import annotations

import http.client
import json
import re
import socket
import ssl
import time
import urllib.parse

from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "notification-configuration-on-zero-retention-stream-rejected"
GROUP = "notifications"
SERVICES = ["kinesisvideo", "sns"]


@tags("axis:rejection", "cap:c1", "cap:c6", "concern:negative-classes", "concern:eventing",
      "concern:data-plane", "dp:endpoint", "plane:control", "plane:data")
def run(ctx) -> None:
    """A stream that retains no data refuses an SNS notification configuration and keeps none; once
    its retention is raised the same configuration is accepted and a tagged fragment is published.

    Reference: https://docs.aws.amazon.com/kinesisvideostreams/latest/dg/notifications.html
    """
    kv = ctx.client("kinesisvideo")
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")

    topic_arn, queue_url = _topic_to_queue(ctx, sns, sqs)
    stream_name, stream_arn = _stream(ctx, kv)
    wanted = {"Status": "ENABLED", "DestinationConfig": {"Uri": topic_arn}}
    refusal = _refused(lambda: kv.update_notification_configuration(
        StreamARN=stream_arn, NotificationConfiguration=wanted))
    assert refusal == ("NoDataRetentionException",
                       "The stream data retention is set to 0 hours."), (
        f"expected NoDataRetentionException for a stream that keeps no data, got {refusal!r}"
    )
    kept = kv.describe_notification_configuration(StreamARN=stream_arn)
    assert "NotificationConfiguration" not in kept, (
        f"a refused configuration must not be kept, got {kept.get('NotificationConfiguration')!r}"
    )

    version = kv.describe_stream(StreamARN=stream_arn)["StreamInfo"]["Version"]
    kv.update_data_retention(StreamARN=stream_arn, CurrentVersion=version,
                             Operation="INCREASE_DATA_RETENTION", DataRetentionChangeInHours=1)
    _await_active(kv, stream_arn)
    kv.update_notification_configuration(StreamARN=stream_arn, NotificationConfiguration=wanted)
    configured = kv.describe_notification_configuration(StreamARN=stream_arn)
    assert configured["NotificationConfiguration"] == wanted, (
        f"the retained stream must describe the configuration just set, got {configured!r}"
    )

    ingest = kv.get_data_endpoint(StreamName=stream_name, APIName="PUT_MEDIA")["DataEndpoint"]
    env = ctx.subprocess_env()
    own = {"aws_access_key_id": env["AWS_ACCESS_KEY_ID"],
           "aws_secret_access_key": env["AWS_SECRET_ACCESS_KEY"]}
    if env.get("AWS_SESSION_TOKEN"):
        own["aws_session_token"] = env["AWS_SESSION_TOKEN"]

    # Notifications start some time after the configuration is set, with no state to poll:
    # one tagged single-fragment session at a time, until a notification arrives.
    put, notes = set(), []
    for attempt in range(8):
        status, acks = _put_media(ctx, ingest, stream_name, own, time.time() - 60.0 + attempt,
                                  [b"retained-%d" % attempt], 0, f"{stream_name[-12:]}-{attempt}")
        numbers = [a["FragmentNumber"] for a in acks if a.get("EventType") == "PERSISTED"]
        assert status == 200 and len(numbers) == 1, (
            f"PutMedia must persist the tagged fragment, got HTTP {status!r} {acks!r}"
        )
        put.update(numbers)
        notes = _drain(sqs, queue_url, 20.0)
        if notes:
            break
    assert notes, "no notification reached the topic's subscriber after retention was raised"
    for envelope in notes:
        body = json.loads(envelope["Message"])
        assert (envelope.get("TopicArn"), body.get("StreamArn")) == (topic_arn, stream_arn), (
            f"the notification must come from this stream through this topic, got {envelope!r}"
        )
        assert body.get("FragmentNumber") in put, (
            f"the notification names a fragment never put: {body!r}"
        )


def _teardown(undo, *not_found):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise
    return run_undo


def _topic_to_queue(ctx, sns, sqs):
    """A standard topic of the check's own delivering into its own queue."""
    name = ctx.unique_name("sim2real-xsvc-kvn-")
    topic_arn = sns.create_topic(Name=name, Tags=[{"Key": "sim2real", "Value": CHECK}])["TopicArn"]
    ctx.on_cleanup(_teardown(lambda: sns.delete_topic(TopicArn=topic_arn), "NotFound"))
    assert re.fullmatch(
        rf"arn:[^:]+:sns:{re.escape(ctx.region)}:{ctx.account}:{re.escape(name)}", topic_arn), (
        f"CreateTopic must answer the ARN of the topic it was sent, got {topic_arn!r}"
    )
    queue_url = sqs.create_queue(QueueName=name, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=queue_url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(QueueUrl=queue_url, AttributeNames=["QueueArn"])[
        "Attributes"]["QueueArn"]
    assert re.fullmatch(
        rf"arn:[^:]+:sqs:{re.escape(ctx.region)}:{ctx.account}:{re.escape(name)}", queue_arn), (
        f"the queue must report the ARN of the queue it was created as, got {queue_arn!r}"
    )
    sqs.set_queue_attributes(QueueUrl=queue_url, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "sns.amazonaws.com"},
                       "Action": "sqs:SendMessage", "Resource": queue_arn,
                       "Condition": {"ArnEquals": {"aws:SourceArn": topic_arn}}}]})})
    sub = sns.subscribe(TopicArn=topic_arn, Protocol="sqs", Endpoint=queue_arn,
                        ReturnSubscriptionArn=True)["SubscriptionArn"]
    ctx.on_cleanup(_teardown(lambda: sns.unsubscribe(SubscriptionArn=sub), "NotFound"))
    return topic_arn, queue_url


def _stream(ctx, kv):
    """A stream that retains no data, polled to ACTIVE."""
    name = ctx.unique_name("sim2real-xsvc-kvz-")
    arn = kv.create_stream(StreamName=name, DataRetentionInHours=0, MediaType="video/h264",
                           Tags={"sim2real": CHECK})["StreamARN"]
    ctx.on_cleanup(_teardown(lambda: kv.delete_stream(StreamARN=arn), "ResourceNotFoundException"))
    assert re.fullmatch(
        rf"arn:[^:]+:kinesisvideo:{re.escape(ctx.region)}:{ctx.account}:stream/"
        rf"{re.escape(name)}/\d+", arn), (
        f"CreateStream must answer the ARN of the stream it was sent, got {arn!r}"
    )
    _await_active(kv, arn)
    return name, arn


def _await_active(kv, arn):
    limit = time.monotonic() + 120.0
    while True:
        state = kv.describe_stream(StreamARN=arn)["StreamInfo"]["Status"]
        if state == "ACTIVE":
            return
        if time.monotonic() > limit:
            raise AssertionError(f"stream stuck in {state!r}")
        time.sleep(2.0)


def _refused(call):
    """The (code, message) a call is refused with; acceptance raises."""
    try:
        got = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, the call answered {got!r}")


def _drain(sqs, queue_url, window_s):
    """Every SNS envelope received over the window, each message deleted once read."""
    got = []
    limit = time.monotonic() + window_s
    while time.monotonic() < limit:
        wait = int(max(1, min(10, limit - time.monotonic())))
        for message in sqs.receive_message(QueueUrl=queue_url, MaxNumberOfMessages=10,
                                           WaitTimeSeconds=wait).get("Messages", []):
            got.append(json.loads(message["Body"]))
            sqs.delete_message(QueueUrl=queue_url, ReceiptHandle=message["ReceiptHandle"])
    return got


_NOTE_KEY = "probe"
_STEP_MS = 500
_READ_S = 20.0


def _vsize(n):
    width = 1
    while n >= (1 << (7 * width)) - 1:
        width += 1
    return ((1 << (7 * width)) | n).to_bytes(width, "big")


def _num(n):
    return n.to_bytes(max(1, (n.bit_length() + 7) // 8), "big")


def _node(tag, *parts):
    body = b"".join(parts)
    return tag + _vsize(len(body)) + body


def _container(frames, tagged_index, note):
    """One Cluster per frame; a segment-level Tags element carrying the notification tag and
    one custom pair follows the Cluster at ``tagged_index``, which it applies to."""
    head = _node(bytes.fromhex("1a45dfa3"), _node(b"\x42\x82", b"matroska"),
                 _node(b"\x42\x87", _num(2)), _node(b"\x42\x85", _num(2)))
    info = _node(bytes.fromhex("1549a966"), _node(bytes.fromhex("2ad7b1"), _num(1_000_000)))
    track = _node(b"\xae", _node(b"\xd7", _num(1)), _node(b"\x73\xc5", _num(7)),
                  _node(b"\x83", _num(1)), _node(b"\x86", b"V_MPEG4/ISO/AVC"))
    body = info + _node(bytes.fromhex("1654ae6b"), track)
    for index, frame in enumerate(frames):
        block = b"\x81" + b"\x00\x00" + b"\x80" + frame
        body += _node(bytes.fromhex("1f43b675"), _node(b"\xe7", _num(index * _STEP_MS)),
                      _node(b"\xa3", block))
        if index == tagged_index:
            body += _node(bytes.fromhex("1254c367"), _node(b"\x73\x73",
                _simple(b"AWS_KINESISVIDEO_NOTIFICATION", b""),
                _simple(_NOTE_KEY.encode(), note.encode())))
    # An unknown-size Segment, as a live producer writes it.
    return head + bytes.fromhex("18538067") + b"\x01" + b"\xff" * 7 + body


def _simple(name, value):
    return _node(bytes.fromhex("67c8"), _node(bytes.fromhex("45a3"), name),
                 _node(bytes.fromhex("4487"), value))


def _tls(verify):
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _put_media(ctx, ingest, stream_name, creds, start, frames, tagged_index, note):
    """One signed PutMedia session; returns the HTTP status and every acknowledgement read
    until each frame persisted, an error arrived or the response ended."""
    url = urllib.parse.urlparse(ctx.endpoint_url(ingest))
    payload = _container(frames, tagged_index, note)
    request = AWSRequest(method="POST", url=f"{url.scheme}://{url.netloc}/putMedia",
                         data=payload, headers={
                             "x-amzn-stream-name": stream_name,
                             "x-amzn-fragment-timecode-type": "RELATIVE",
                             "x-amzn-producer-start-timestamp": f"{start:.3f}",
                             "x-amz-content-sha256": "UNSIGNED-PAYLOAD",
                         })
    signer_creds = Credentials(creds["aws_access_key_id"], creds["aws_secret_access_key"],
                               creds.get("aws_session_token"))

    class _Unsigned(SigV4Auth):
        def payload(self, request):  # noqa: ARG002 - the body is sent unsigned
            return "UNSIGNED-PAYLOAD"

    _Unsigned(signer_creds, "kinesisvideo", ctx.region).add_auth(request)
    if url.scheme == "http":
        conn = http.client.HTTPConnection(url.netloc, timeout=_READ_S)
    else:
        conn = http.client.HTTPSConnection(url.netloc, timeout=_READ_S,
                                           context=_tls(ctx.http_verify))
    acks, pending = [], ""
    decoder = json.JSONDecoder()
    try:
        conn.request("POST", "/putMedia", body=payload, headers=dict(request.headers))
        response = conn.getresponse()
        limit = time.monotonic() + 60.0
        while time.monotonic() < limit:
            try:
                chunk = response.read1(4096)
            except (socket.timeout, TimeoutError):
                break
            if not chunk:
                break
            pending += chunk.decode("utf-8", "replace")
            while pending.strip():
                pending = pending.lstrip()
                try:
                    ack, used = decoder.raw_decode(pending)
                except ValueError:
                    break
                acks.append(ack)
                pending = pending[used:]
            kinds = [a.get("EventType") for a in acks]
            if "ERROR" in kinds or kinds.count("PERSISTED") >= len(frames):
                break
        return response.status, acks
    finally:
        conn.close()



if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
