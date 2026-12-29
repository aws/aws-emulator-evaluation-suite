"""get-media-without-kms-permission-on-stream-key-rejected."""
from __future__ import annotations

import hashlib
import http.client
import json
import re
import socket
import ssl
import time
import urllib.parse

from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.config import Config
from botocore.credentials import Credentials
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-media-without-kms-permission-on-stream-key-rejected"
GROUP = "encryption"
SERVICES = ["kinesis-video-media", "kms"]

_READ_CONFIG = Config(read_timeout=45, connect_timeout=15, retries={"max_attempts": 1})
_KMS_DENIED_ID = "4500"
_KMS_DENIED_CODE = "KMS_KEY_ACCESS_DENIED"


def _teardown(undo, *not_found):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _ssl_context(verify):
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _wait(ctx, read, done, what, cap_s=120.0, attempts=10):
    """Poll ``read()`` with backoff until ``done(value)``; raise when attempts or time run out."""
    left = ctx.time_left()
    left = 600.0 if left is None else left
    deadline = time.monotonic() + max(10.0, min(cap_s, left - 60.0))
    delay = 2.0
    for _ in range(attempts):
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            break
        time.sleep(delay)
        delay = min(delay * 1.5, 10.0)
    raise AssertionError(f"{what} not reached; last observed {value!r}")


# -- a minimal Matroska producer: one Cluster becomes one fragment ---------------------------


def _size(n):
    width = 1
    while n >= (1 << (7 * width)) - 1:
        width += 1
    return ((1 << (7 * width)) | n).to_bytes(width, "big")


def _num(n):
    return n.to_bytes(max(1, (n.bit_length() + 7) // 8), "big")


def _elem(eid, body):
    return eid + _size(len(body)) + body


_SPS = bytes.fromhex("6742c01eda0280bfe5c044000003000400000300c83c58ba80")
_PPS = bytes.fromhex("68ce3c80")
_AVC_CONFIG = (
    bytes([1, 0x42, 0xC0, 0x1E, 0xFF, 0xE1]) + len(_SPS).to_bytes(2, "big") + _SPS
    + b"\x01" + len(_PPS).to_bytes(2, "big") + _PPS
)


def _matroska(frame):
    head = _elem(b"\x1a\x45\xdf\xa3", (
        _elem(b"\x42\x86", _num(1)) + _elem(b"\x42\xf7", _num(1))
        + _elem(b"\x42\xf2", _num(4)) + _elem(b"\x42\xf3", _num(8))
        + _elem(b"\x42\x82", b"matroska") + _elem(b"\x42\x87", _num(4))
        + _elem(b"\x42\x85", _num(2))
    ))
    info = _elem(b"\x15\x49\xa9\x66", (
        _elem(b"\x2a\xd7\xb1", _num(1_000_000))
        + _elem(b"\x4d\x80", b"kvs-key-probe") + _elem(b"\x57\x41", b"kvs-key-probe")
    ))
    video = _elem(b"\xe0", _elem(b"\xb0", _num(640)) + _elem(b"\xba", _num(480)))
    track = _elem(b"\xae", (
        _elem(b"\xd7", _num(1)) + _elem(b"\x73\xc5", _num(7)) + _elem(b"\x83", _num(1))
        + _elem(b"\x86", b"V_MPEG4/ISO/AVC") + _elem(b"\x63\xa2", _AVC_CONFIG) + video
    ))
    block = _size(1) + b"\x00\x00" + b"\x80" + frame
    cluster = _elem(b"\x1f\x43\xb6\x75", _elem(b"\xe7", _num(0)) + _elem(b"\xa3", block))
    segment_body = info + _elem(b"\x16\x54\xae\x6b", track) + cluster
    return head + _elem(b"\x18\x53\x80\x67", segment_body)


_CONTAINERS = {
    b"\x18\x53\x80\x67", b"\x1f\x43\xb6\x75", b"\x12\x54\xc3\x67", b"\x73\x73", b"\x67\xc8",
}


def _read_id(data, i):
    first = data[i]
    width = next(w for w in range(1, 5) if first & (0x80 >> (w - 1)))
    return data[i:i + width], i + width


def _read_size(data, i):
    first = data[i]
    width = next(w for w in range(1, 9) if first & (0x80 >> (w - 1)))
    value = first & ((0x80 >> (width - 1)) - 1)
    for b in data[i + 1:i + width]:
        value = (value << 8) | b
    unknown = value == (1 << (7 * width)) - 1
    return (None if unknown else value), i + width


def _simple_tags(data):
    """Every (TagName, TagString) pair in a Matroska byte stream, in order."""
    pairs, name, i = [], None, 0
    while i < len(data):
        try:
            eid, j = _read_id(data, i)
            size, k = _read_size(data, j)
        except (StopIteration, IndexError):
            break
        if eid in _CONTAINERS:
            i = k
            continue
        if size is None:
            break
        value = data[k:k + size]
        if eid == b"\x45\xa3":
            name = value.decode("utf-8", "replace")
        elif eid == b"\x44\x87" and name is not None:
            pairs.append((name, value.decode("utf-8", "replace")))
            name = None
        i = k + size
    return pairs


# -- PutMedia: no SDK models it, so the request is signed and sent by hand ---------------------


def _put_media(ctx, endpoint, stream_arn, creds, body):
    """POST /putMedia and collect acknowledgements until one is terminal -> (status, acks)."""
    url = urllib.parse.urlparse(ctx.endpoint_url(endpoint))
    headers = {
        "x-amzn-stream-arn": stream_arn,
        "x-amzn-fragment-timecode-type": "RELATIVE",
        "x-amzn-producer-start-timestamp": f"{time.time():.3f}",
        "Content-Type": "application/octet-stream",
        "x-amz-content-sha256": hashlib.sha256(body).hexdigest(),
    }
    req = AWSRequest(method="POST", url=f"{url.scheme}://{url.netloc}/putMedia",
                     data=body, headers=headers)
    SigV4Auth(creds, "kinesisvideo", ctx.region).add_auth(req)
    if url.scheme == "https":
        conn = http.client.HTTPSConnection(url.netloc, timeout=20,
                                           context=_ssl_context(ctx.http_verify))
    else:
        conn = http.client.HTTPConnection(url.netloc, timeout=20)
    acks, pending = [], ""
    try:
        conn.request("POST", "/putMedia", body=body, headers=dict(req.headers.items()))
        resp = conn.getresponse()
        if resp.status != 200:
            return resp.status, [{"body": resp.read(2000).decode("utf-8", "replace")}]
        decoder = json.JSONDecoder()
        stop = time.monotonic() + 60.0
        while time.monotonic() < stop:
            try:
                chunk = resp.read1(4096)
            except (socket.timeout, TimeoutError):
                break
            if not chunk:
                break
            pending += chunk.decode("utf-8", "replace")
            while pending.strip():
                pending = pending.lstrip()
                try:
                    ack, end = decoder.raw_decode(pending)
                except ValueError:
                    break
                acks.append(ack)
                pending = pending[end:]
            if any(a.get("EventType") in ("PERSISTED", "ERROR") for a in acks):
                break
        return resp.status, acks
    finally:
        conn.close()


def _terminal(acks):
    """('PERSISTED', None) or ('ERROR', (id, code)) from a PutMedia acknowledgement list."""
    for ack in acks:
        if ack.get("EventType") == "ERROR":
            return "ERROR", (str(ack.get("ErrorId")), ack.get("ErrorCode"))
        if ack.get("EventType") == "PERSISTED":
            return "PERSISTED", None
    return None, None


def _get_media(ctx, endpoint, stream_arn, creds=None):
    """The whole GetMedia body from the stream's earliest fragment, read until the server stops."""
    media = ctx.client("kinesis-video-media", endpoint_url=ctx.endpoint_url(endpoint),
                       config=_READ_CONFIG, creds=creds)
    resp = media.get_media(StreamARN=stream_arn,
                           StartSelector={"StartSelectorType": "EARLIEST"})
    stream = resp["Payload"]
    try:
        return stream.read()
    finally:
        stream.close()


def _error_tags(data):
    tags_ = dict(_simple_tags(data))
    return tags_.get("AWS_KINESISVIDEO_ERROR_ID"), tags_.get("AWS_KINESISVIDEO_ERROR_CODE")


@tags("axis:rejection", "cap:c6", "cap:c7", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A customer-key stream is created by a caller with no KMS permission, since the key is only
    used by media calls; that caller's GetMedia and PutMedia then fail on the key, and succeed
    once it may use the key.

    Reference: https://docs.aws.amazon.com/kinesisvideostreams/latest/dg/how-kms.html
    Reference: https://docs.aws.amazon.com/kinesisvideostreams/latest/APIReference/API_dataplane_GetMedia.html
    """
    kms = ctx.client("kms")
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    kv = ctx.client("kinesisvideo")
    name = ctx.unique_name("sim2real-xsvc-kvkms-")

    key_arn = kms.create_key(
        Description=f"{name} stream key", Tags=[{"TagKey": "sim2real", "TagValue": CHECK}]
    )["KeyMetadata"]["Arn"]
    ctx.on_cleanup(_teardown(
        lambda k=key_arn: kms.schedule_key_deletion(KeyId=k, PendingWindowInDays=7),
        "NotFoundException",
    ))
    key_shape = rf"arn:([a-z-]+):kms:{re.escape(ctx.region)}:{ctx.account}:key/[0-9a-f-]{{36}}"
    key_match = re.fullmatch(key_shape, key_arn)
    assert key_match, "CreateKey returned an ARN that is not a key ARN of this account and Region"
    partition = key_match.group(1)

    stream_resource = f"arn:{partition}:kinesisvideo:{ctx.region}:{ctx.account}:stream/{name}/*"
    media_only = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Action": ["kinesisvideo:CreateStream", "kinesisvideo:TagStream",
                   "kinesisvideo:DescribeStream", "kinesisvideo:GetDataEndpoint",
                   "kinesisvideo:PutMedia", "kinesisvideo:GetMedia"],
        "Resource": stream_resource,
    }]}
    with_key = {"Version": "2012-10-17", "Statement": media_only["Statement"] + [{
        "Effect": "Allow", "Action": ["kms:GenerateDataKey", "kms:Decrypt"], "Resource": key_arn,
    }]}
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"AWS": f"arn:{partition}:iam::{ctx.account}:root"},
        "Action": "sts:AssumeRole",
    }]}
    role_arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="media", PolicyDocument=json.dumps(media_only))
    ctx.on_cleanup(_teardown(
        lambda n=name: iam.delete_role_policy(RoleName=n, PolicyName="media"), "NoSuchEntity"
    ))

    def _assume():
        try:
            return sts.assume_role(RoleArn=role_arn, RoleSessionName="producer")["Credentials"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "AccessDenied":
                return None
            raise

    issued = _wait(ctx, _assume, lambda c: c is not None, "the new role becoming assumable")
    role_creds = {"aws_access_key_id": issued["AccessKeyId"],
                  "aws_secret_access_key": issued["SecretAccessKey"],
                  "aws_session_token": issued["SessionToken"]}
    role_signer = Credentials(issued["AccessKeyId"], issued["SecretAccessKey"],
                              issued["SessionToken"])
    env = ctx.subprocess_env()
    own_signer = Credentials(env["AWS_ACCESS_KEY_ID"], env["AWS_SECRET_ACCESS_KEY"],
                             env.get("AWS_SESSION_TOKEN"))
    role_kv = ctx.client("kinesisvideo", creds=role_creds)

    def _create():
        try:
            return role_kv.create_stream(StreamName=name, DataRetentionInHours=1,
                                         MediaType="video/h264", KmsKeyId=key_arn,
                                         Tags={"sim2real": CHECK})["StreamARN"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "AccessDeniedException":
                return None
            raise

    def _delete_stream(arn):
        kv.delete_stream(StreamARN=arn)
        _wait(ctx, lambda: _stream_status(kv, arn), lambda s: s is None,
              f"stream {name!r} being gone", cap_s=300.0, attempts=60)

    # Registered before the create so a create that lands late is still removed.
    ctx.on_cleanup(lambda: _delete_named_stream(kv, name, _delete_stream))
    stream_arn = _wait(ctx, _create, lambda a: a is not None,
                       "CreateStream by a principal holding no KMS permission")
    stream_shape = (rf"arn:{partition}:kinesisvideo:{re.escape(ctx.region)}:{ctx.account}:"
                    rf"stream/{re.escape(name)}/\d+")
    assert re.fullmatch(stream_shape, stream_arn), (
        "CreateStream returned an ARN that is not this stream's ARN in this account and Region"
    )
    _wait(ctx, lambda: _stream_status(kv, stream_arn), lambda s: s == "ACTIVE",
          f"stream {name!r} reaching ACTIVE")
    info = kv.describe_stream(StreamARN=stream_arn)["StreamInfo"]
    assert info["KmsKeyId"] == key_arn, (
        f"the stream reports key {info['KmsKeyId']!r}, expected the key it was created with"
    )

    put_ep = kv.get_data_endpoint(StreamARN=stream_arn, APIName="PUT_MEDIA")["DataEndpoint"]
    get_ep = kv.get_data_endpoint(StreamARN=stream_arn, APIName="GET_MEDIA")["DataEndpoint"]
    first = name.encode() + b"/first-frame/" + bytes(200)
    second = name.encode() + b"/second-frame/" + bytes(200)
    third = name.encode() + b"/third-frame/" + bytes(200)

    status, acks = _put_media(ctx, put_ep, stream_arn, own_signer, _matroska(first))
    assert status == 200 and _terminal(acks) == ("PERSISTED", None), (
        f"PutMedia by a caller allowed to use the key: HTTP {status!r}, acks {acks!r}"
    )

    def _role_read():
        try:
            return _get_media(ctx, get_ep, stream_arn, role_creds)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NotAuthorizedException":
                return None  # the role's kinesisvideo grant is still propagating
            raise

    denied = _wait(ctx, _role_read, lambda d: d is not None, "GetMedia by the role answering")
    assert _error_tags(denied) == (_KMS_DENIED_ID, _KMS_DENIED_CODE), (
        f"GetMedia without kms:Decrypt carried error tags {_error_tags(denied)!r}, expected "
        f"{(_KMS_DENIED_ID, _KMS_DENIED_CODE)!r}"
    )
    assert first not in denied, "GetMedia without kms:Decrypt still served the stored frame"

    status, acks = _put_media(ctx, put_ep, stream_arn, role_signer, _matroska(second))
    assert status == 200 and _terminal(acks) == ("ERROR", (_KMS_DENIED_ID, _KMS_DENIED_CODE)), (
        f"PutMedia without kms:GenerateDataKey: HTTP {status!r}, acks {acks!r}, expected an "
        f"ERROR acknowledgement {(_KMS_DENIED_ID, _KMS_DENIED_CODE)!r}"
    )
    refused = [a for a in acks if a.get("EventType") == "PERSISTED"]
    assert refused == [], f"a fragment refused on its key was still acknowledged as {refused!r}"

    iam.put_role_policy(RoleName=name, PolicyName="media", PolicyDocument=json.dumps(with_key))

    def _granted_read():
        data = _role_read()
        return data if data is not None and _error_tags(data) == (None, None) else None

    granted = _wait(ctx, _granted_read, lambda d: d is not None,
                    "GetMedia by the role once it may use the key")
    assert first in granted, "GetMedia with kms:Decrypt did not return the stored frame"

    def _role_put():
        status_, acks_ = _put_media(ctx, put_ep, stream_arn, role_signer, _matroska(third))
        outcome = _terminal(acks_)
        if outcome == ("ERROR", (_KMS_DENIED_ID, _KMS_DENIED_CODE)):
            return None  # the key grant is still propagating
        return status_, outcome, acks_

    status, outcome, acks = _wait(ctx, _role_put, lambda r: r is not None,
                                  "PutMedia by the role once it may use the key")
    assert status == 200 and outcome == ("PERSISTED", None), (
        f"PutMedia with kms:GenerateDataKey: HTTP {status!r}, acks {acks!r}"
    )
    final = _wait(ctx, _granted_read, lambda d: d is not None and third in d,
                  "the role reading back the frame it stored")
    assert first in final, "the role's read lost the frame stored before its grant"


def _stream_status(kv, arn):
    try:
        return kv.describe_stream(StreamARN=arn)["StreamInfo"]["Status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return None
        raise


def _delete_named_stream(kv, name, delete):
    try:
        arn = kv.describe_stream(StreamName=name)["StreamInfo"]["StreamARN"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    delete(arn)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
