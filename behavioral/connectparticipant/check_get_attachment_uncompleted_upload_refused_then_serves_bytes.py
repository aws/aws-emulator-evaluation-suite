"""get-attachment-uncompleted-upload-refused-then-serves-bytes."""
from __future__ import annotations

import json
import re
import ssl
import time
import urllib.request
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-attachment-uncompleted-upload-refused-then-serves-bytes"
GROUP = "attachments"
SERVICES = ["connectparticipant"]


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """GetAttachment refuses an uploaded file whose upload was never completed with ValidationException;
    once CompleteAttachmentUpload confirms it, the same call returns a URL serving exactly the bytes sent.
    """
    chat = _open_chat(ctx, attachments={"extensions": ["txt"], "max_bytes": 1048576})
    cp, token = chat["cp"], chat["token"]
    payload = f"packing slip {uuid.uuid4().hex}\n".encode()
    upload = _first_upload(cp, token, "packing-slip.txt", payload)
    attachment_id = upload.get("AttachmentId")
    assert _UUID.fullmatch(attachment_id or ""), f"AttachmentId should be a UUID, got {upload!r}"
    status = _put_bytes(ctx, upload, payload)
    assert status == 200, f"the presigned upload should answer 200, got {status!r}"

    early = _refusal(lambda: cp.get_attachment(ConnectionToken=token, AttachmentId=attachment_id))
    assert early == ("ValidationException", _INVALID_PARAMS), (
        f"GetAttachment before CompleteAttachmentUpload should be refused, got {early!r}"
    )
    listed = [
        a for item in _transcript(cp, token) for a in item.get("Attachments") or [] if a.get("AttachmentId") == attachment_id
    ]
    assert listed == [], f"an uncompleted upload should not be in the transcript, got {listed!r}"

    cp.complete_attachment_upload(ConnectionToken=token, AttachmentIds=[attachment_id], ClientToken=str(uuid.uuid4()))

    def statuses():
        return [
            a.get("Status")
            for item in _transcript(cp, token)
            for a in item.get("Attachments") or []
            if a.get("AttachmentId") == attachment_id
        ]

    final = _poll(statuses, lambda s: s and "IN_PROGRESS" not in s, "the attachment's scan to settle", 120.0)
    assert final == ["APPROVED"], f"the completed text file should be listed once as APPROVED, got {final!r}"

    got = cp.get_attachment(ConnectionToken=token, AttachmentId=attachment_id, UrlExpiryInSeconds=60)
    assert got["AttachmentSizeInBytes"] == len(payload), (
        f"GetAttachment should report {len(payload)} bytes, got {got['AttachmentSizeInBytes']!r}"
    )
    with urllib.request.urlopen(ctx.endpoint_url(got["Url"]), timeout=30, context=_tls(ctx.http_verify)) as resp:
        body = resp.read()
    assert body == payload, f"the download URL should serve the uploaded bytes, got {body[:80]!r}"


_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_INVALID_PARAMS = "Specified request parameter(s) are invalid."
_INSTANCE_GONE_S = 240.0


def _code(exc: ClientError) -> str:
    return exc.response["Error"]["Code"]


def _refusal(fn) -> tuple:
    """The (code, message) ``fn`` is refused with; an accepted call raises, naming its answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return _code(exc), exc.response["Error"].get("Message")
    answer.pop("ResponseMetadata", None)
    raise AssertionError(f"expected a refusal, but the call was accepted: {answer!r}")


def _wait_status(connect, instance_id: str) -> str:
    """Poll DescribeInstance until the instance leaves CREATION_IN_PROGRESS."""
    deadline = time.monotonic() + 300
    while True:
        status = connect.describe_instance(InstanceId=instance_id)["Instance"]["InstanceStatus"]
        if status != "CREATION_IN_PROGRESS":
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"instance still {status!r} after 300 s")
        time.sleep(2)


def _drop_instance(connect, instance_id: str) -> None:
    """Delete the instance and wait until DescribeInstance no longer finds it."""
    try:
        connect.delete_instance(InstanceId=instance_id)
    except ClientError as exc:
        if _code(exc) != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + _INSTANCE_GONE_S
    while True:
        try:
            connect.describe_instance(InstanceId=instance_id)
        except ClientError as exc:
            if _code(exc) == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"instance still present {_INSTANCE_GONE_S:.0f} s after DeleteInstance")
        time.sleep(2)


def _drop_bucket(s3, bucket: str) -> None:
    """Empty and delete the attachments bucket; it is gone already when NoSuchBucket."""
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
            if keys:
                errors = s3.delete_objects(Bucket=bucket, Delete={"Objects": keys}).get("Errors")
                if errors:
                    raise AssertionError(f"objects left in the bucket: {errors[:3]!r}")
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if _code(exc) != "NoSuchBucket":
            raise


def _routing_flow(queue_arn: str) -> str:
    """A flow that greets the customer and parks the chat in a queue, so it stays open."""
    actions = [
        ("hello", "MessageParticipant", {"Text": "Thanks for reaching out."}, "pick", []),
        ("pick", "UpdateContactTargetQueue", {"QueueId": queue_arn}, "park", ["NoMatchingError"]),
        ("park", "TransferContactToQueue", {}, "bye", ["QueueAtCapacity", "NoMatchingError"]),
    ]
    blocks = [
        {
            "Identifier": ident,
            "Type": kind,
            "Parameters": params,
            "Transitions": {
                "NextAction": nxt,
                "Errors": [{"NextAction": "bye", "ErrorType": e} for e in errors or ["NoMatchingError"]],
            },
        }
        for ident, kind, params, nxt, errors in actions
    ]
    blocks.append({"Identifier": "bye", "Type": "DisconnectParticipant", "Parameters": {}, "Transitions": {}})
    return json.dumps({"Version": "2019-10-30", "StartAction": "hello", "Actions": blocks})


def _open_chat(ctx, *, attachments: dict | None = None) -> dict:
    """A fresh instance, a routing flow, an optional attachments setup, and a connected customer."""
    connect = ctx.client("connect")
    instance_id = connect.create_instance(
        IdentityManagementType="CONNECT_MANAGED",
        InstanceAlias=ctx.unique_name("sim2real-cpx-").lower()[:40],
        InboundCallsEnabled=True,
        OutboundCallsEnabled=False,
        Tags={"sim2real": CHECK},
    )["Id"]
    s3 = ctx.client("s3")
    bucket = None
    if attachments is not None:
        bucket = ctx.unique_name("sim2real-cpx-att-").lower()[:60]
        # The bucket outlives the instance that writes to it, so its cleanup is registered first.
        ctx.on_cleanup(lambda b=bucket: _drop_bucket(s3, b))
    ctx.on_cleanup(lambda i=instance_id: _drop_instance(connect, i))
    status = _wait_status(connect, instance_id)
    assert status == "ACTIVE", f"new instance ended {status!r}, not ACTIVE"

    queues = [
        q
        for page in connect.get_paginator("list_queues").paginate(InstanceId=instance_id, QueueTypes=["STANDARD"])
        for q in page["QueueSummaryList"]
    ]
    basic = [q["Arn"] for q in queues if q.get("Name") == "BasicQueue"]
    assert len(basic) == 1, f"a new instance should hold one BasicQueue, got {[q.get('Name') for q in queues]!r}"
    flow_id = connect.create_contact_flow(
        InstanceId=instance_id,
        Name=ctx.unique_name("sim2real-cpx-flow-"),
        Type="CONTACT_FLOW",
        Content=_routing_flow(basic[0]),
        Tags={"sim2real": CHECK},
    )["ContactFlowId"]

    if attachments is not None:
        if ctx.region == "us-east-1":
            # S3 refuses a LocationConstraint naming us-east-1, its default Region.
            s3.create_bucket(Bucket=bucket)
        else:
            s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
        s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
        # Connect writes and scans chat files in this bucket on behalf of this account only.
        grant = {
            "Effect": "Allow",
            "Principal": {"Service": "connect.amazonaws.com"},
            "Action": ["s3:PutObject", "s3:GetObject"],
            "Resource": f"arn:aws:s3:::{bucket}/*",
            "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
        }
        s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps({"Version": "2012-10-17", "Statement": [grant]}))
        connect.associate_instance_storage_config(
            InstanceId=instance_id,
            ResourceType="ATTACHMENTS",
            StorageConfig={"StorageType": "S3", "S3Config": {"BucketName": bucket, "BucketPrefix": "chat"}},
        )
        connect.update_attached_files_configuration(
            InstanceId=instance_id,
            AttachmentScope="CHAT",
            ExtensionConfiguration={"AllowedExtensions": [{"Extension": e} for e in attachments["extensions"]]},
            MaximumSizeLimitInBytes=attachments["max_bytes"],
        )

    chat = connect.start_chat_contact(
        InstanceId=instance_id,
        ContactFlowId=flow_id,
        ParticipantDetails={"DisplayName": "sim2real-shopper"},
        ChatDurationInMinutes=60,
    )
    cp = ctx.client("connectparticipant")
    creds = cp.create_participant_connection(
        ParticipantToken=chat["ParticipantToken"], Type=["CONNECTION_CREDENTIALS"]
    )["ConnectionCredentials"]
    return {"connect": connect, "cp": cp, "instance_id": instance_id, "token": creds["ConnectionToken"]}


def _transcript(cp, token: str) -> list:
    """Every transcript item, oldest first, following NextToken to the end."""
    items, kwargs = [], {"ConnectionToken": token, "SortOrder": "ASCENDING", "MaxResults": 100}
    while True:
        page = cp.get_transcript(**kwargs)
        items += page["Transcript"]
        if not page.get("NextToken"):
            return items
        kwargs["NextToken"] = page["NextToken"]


def _poll(read, done, what: str, budget_s: float = 90.0):
    """read() until done(value); raises naming ``what`` and the last value when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget_s:.0f} s; last read {value!r}")
        time.sleep(2)


def _tls(verify):
    """An SSL context honouring the target's verify setting for the presigned upload and download."""
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _begin_upload(cp, token: str, name: str, size: int, content_type: str = "text/plain") -> dict:
    return cp.start_attachment_upload(
        ConnectionToken=token,
        ContentType=content_type,
        AttachmentSizeInBytes=size,
        AttachmentName=name,
        ClientToken=str(uuid.uuid4()),
    )


def _first_upload(cp, token: str, name: str, payload: bytes) -> dict:
    """StartAttachmentUpload once the new storage association serves the chat.

    A just-associated attachments bucket is refused on and off for a while; the retry backs off.
    """
    delay = 2.0
    for attempt in range(10):
        try:
            return _begin_upload(cp, token, name, len(payload))
        except ClientError as exc:
            if _code(exc) not in ("ValidationException", "AccessDeniedException") or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 30.0)
    raise AssertionError("unreachable")


def _put_bytes(ctx, upload: dict, payload: bytes) -> int:
    """PUT the payload to the presigned upload URL with the headers it must carry.

    A bucket just associated with the instance can refuse the presigned PUT with 403 for a while.
    """
    meta = upload["UploadMetadata"]
    url, route = ctx.endpoint_route(meta["Url"])
    delay = 2.0
    for attempt in range(6):
        request = urllib.request.Request(
            url, data=payload, method="PUT", headers={**meta.get("HeadersToInclude", {}), **route}
        )
        try:
            with urllib.request.urlopen(request, timeout=30, context=_tls(ctx.http_verify)) as resp:
                return resp.status
        except urllib.error.HTTPError as exc:
            if exc.code != 403 or attempt == 5:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 20.0)
    raise AssertionError("unreachable")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
