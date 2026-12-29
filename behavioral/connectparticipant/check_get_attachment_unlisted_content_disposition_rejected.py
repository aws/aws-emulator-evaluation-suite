"""get-attachment-unlisted-content-disposition-rejected."""
from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.request
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-attachment-unlisted-content-disposition-rejected"
GROUP = "attachments"
SERVICES = ["connectparticipant"]

_FILE_NAME = "delivery-note.txt"
_BAD_REQUEST = "Invalid request body"


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """GetAttachment refuses a UrlContentDisposition outside INLINE and ATTACHMENT and returns no URL,
    while each listed value yields a download URL serving the file with that Content-Disposition.
    """
    cp, token = _chat_with_attachments(ctx)
    payload = f"delivery note {uuid.uuid4().hex}\n".encode()
    attachment_id = _upload(ctx, cp, token, payload)

    refused = _refusal(
        lambda: cp.get_attachment(ConnectionToken=token, AttachmentId=attachment_id, UrlContentDisposition="DOWNLOAD")
    )
    assert refused == ("InvalidRequestException", _BAD_REQUEST), (
        f"a disposition outside INLINE and ATTACHMENT should be refused as an invalid body, got {refused!r}"
    )

    served = {}
    for disposition in ("ATTACHMENT", "INLINE"):
        got = cp.get_attachment(
            ConnectionToken=token, AttachmentId=attachment_id, UrlContentDisposition=disposition, UrlExpiryInSeconds=60
        )
        assert got["AttachmentSizeInBytes"] == len(payload), (
            f"{disposition}: size should be {len(payload)}, got {got['AttachmentSizeInBytes']!r}"
        )
        status, header, body = _download(ctx, got["Url"])
        assert (status, body) == (200, payload), (
            f"{disposition}: the URL should serve the uploaded bytes, got {status!r} {body[:60]!r}"
        )
        served[disposition] = header

    want = {"ATTACHMENT": f'attachment; filename="{_FILE_NAME}"', "INLINE": "inline"}
    assert served == want, (
        f"each URL should carry its requested Content-Disposition, got {served!r}"
    )


def _code(exc: ClientError) -> str:
    return exc.response["Error"]["Code"]


def _refusal(fn) -> tuple:
    """(code, message) of the refusal; a call that is accepted raises, quoting what it returned."""
    try:
        answer = fn()
    except ClientError as exc:
        return _code(exc), exc.response["Error"].get("Message")
    answer.pop("ResponseMetadata", None)
    raise AssertionError(f"the call should have been refused, it returned {answer!r}")


def _tls(verify):
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _budget(ctx, want: float) -> float:
    """``want`` seconds, shortened to what the check has left, never below 5 s."""
    left = ctx.time_left()
    return want if left is None else max(5.0, min(want, left - 60.0))


def _wait_until(read, done, what: str, budget_s: float):
    """read() until done(value); raises naming ``what`` and the last value once the budget is spent."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s:.0f} s; last saw {value!r}")
        time.sleep(2)


def _download(ctx, url: str) -> tuple:
    """(status, Content-Disposition, body) of a GET on a published download URL."""
    with urllib.request.urlopen(ctx.endpoint_url(url), timeout=30, context=_tls(ctx.http_verify)) as resp:
        return resp.status, resp.headers.get("Content-Disposition"), resp.read()


def _delete_instance(connect, instance_id: str) -> None:
    """DeleteInstance, then wait until DescribeInstance answers not found."""
    try:
        connect.delete_instance(InstanceId=instance_id)
    except ClientError as exc:
        if _code(exc) != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + 45.0
    while True:
        try:
            connect.describe_instance(InstanceId=instance_id)
        except ClientError as exc:
            if _code(exc) == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError("the instance is still described 45 s after DeleteInstance")
        time.sleep(2)


def _delete_bucket(s3, bucket: str) -> None:
    """Remove every object, then the bucket; NoSuchBucket means it is already gone."""
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            objects = [{"Key": o["Key"]} for o in page.get("Contents", [])]
            if objects:
                failed = s3.delete_objects(Bucket=bucket, Delete={"Objects": objects}).get("Errors")
                if failed:
                    raise AssertionError(f"{len(failed)} object(s) could not be deleted: {failed[:2]!r}")
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if _code(exc) != "NoSuchBucket":
            raise


def _queue_flow(queue_arn: str) -> str:
    """A flow that sends the customer to the given queue, where the chat waits for an agent."""
    on_error = [{"NextAction": "close", "ErrorType": "NoMatchingError"}]
    actions = [
        {
            "Identifier": "set-queue",
            "Type": "UpdateContactTargetQueue",
            "Parameters": {"QueueId": queue_arn},
            "Transitions": {"NextAction": "enqueue", "Errors": on_error},
        },
        {
            "Identifier": "enqueue",
            "Type": "TransferContactToQueue",
            "Parameters": {},
            "Transitions": {
                "NextAction": "close",
                "Errors": [{"NextAction": "close", "ErrorType": "QueueAtCapacity"}, *on_error],
            },
        },
        {"Identifier": "close", "Type": "DisconnectParticipant", "Parameters": {}, "Transitions": {}},
    ]
    return json.dumps({"Version": "2019-10-30", "StartAction": "set-queue", "Actions": actions})


def _chat_with_attachments(ctx) -> tuple:
    """A new instance with chat attachments stored in the check's bucket, and a connected customer."""
    s3 = ctx.client("s3")
    connect = ctx.client("connect")
    bucket = ctx.unique_name("sim2real-behav-cpdisp-").lower()[:63]
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    # Registered before the instance, so it runs after the instance is gone.
    ctx.on_cleanup(lambda b=bucket: _delete_bucket(s3, b))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    instance_id = connect.create_instance(
        IdentityManagementType="CONNECT_MANAGED",
        InstanceAlias=ctx.unique_name("sim2real-behav-cpdisp-").lower()[:45],
        InboundCallsEnabled=True,
        OutboundCallsEnabled=False,
        Tags={"sim2real": CHECK},
    )["Id"]
    ctx.on_cleanup(lambda i=instance_id: _delete_instance(connect, i))
    status = _wait_until(
        lambda: connect.describe_instance(InstanceId=instance_id)["Instance"]["InstanceStatus"],
        lambda s: s != "CREATION_IN_PROGRESS",
        "the instance leaving CREATION_IN_PROGRESS",
        _budget(ctx, 300.0),
    )
    assert status == "ACTIVE", f"the new instance should become ACTIVE, it is {status!r}"

    standard = [
        q
        for page in connect.get_paginator("list_queues").paginate(InstanceId=instance_id, QueueTypes=["STANDARD"])
        for q in page["QueueSummaryList"]
    ]
    basic = [q["Arn"] for q in standard if q.get("Name") == "BasicQueue"]
    assert len(basic) == 1, f"a new instance should have one BasicQueue, its queues are {[q.get('Name') for q in standard]!r}"
    flow_id = connect.create_contact_flow(
        InstanceId=instance_id,
        Name=ctx.unique_name("sim2real-behav-cpdisp-flow-"),
        Type="CONTACT_FLOW",
        Content=_queue_flow(basic[0]),
        Tags={"sim2real": CHECK},
    )["ContactFlowId"]

    # Connect writes chat files to the bucket only on behalf of this account.
    statement = {
        "Effect": "Allow",
        "Principal": {"Service": "connect.amazonaws.com"},
        "Action": ["s3:PutObject", "s3:GetObject"],
        "Resource": f"arn:aws:s3:::{bucket}/*",
        "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
    }
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps({"Version": "2012-10-17", "Statement": [statement]}))
    connect.associate_instance_storage_config(
        InstanceId=instance_id,
        ResourceType="ATTACHMENTS",
        StorageConfig={"StorageType": "S3", "S3Config": {"BucketName": bucket, "BucketPrefix": "files"}},
    )
    connect.update_attached_files_configuration(
        InstanceId=instance_id,
        AttachmentScope="CHAT",
        ExtensionConfiguration={"AllowedExtensions": [{"Extension": "txt"}]},
        MaximumSizeLimitInBytes=1048576,
    )

    chat = connect.start_chat_contact(
        InstanceId=instance_id,
        ContactFlowId=flow_id,
        ParticipantDetails={"DisplayName": "Mary Major"},
        ChatDurationInMinutes=60,
    )
    cp = ctx.client("connectparticipant")
    creds = cp.create_participant_connection(ParticipantToken=chat["ParticipantToken"], Type=["CONNECTION_CREDENTIALS"])
    return cp, creds["ConnectionCredentials"]["ConnectionToken"]


def _start_upload(cp, token: str, size: int) -> dict:
    """StartAttachmentUpload, retried while a just-associated attachments store is not yet in effect."""
    delay = 2.0
    for attempt in range(8):
        try:
            return cp.start_attachment_upload(
                ConnectionToken=token,
                ContentType="text/plain",
                AttachmentSizeInBytes=size,
                AttachmentName=_FILE_NAME,
                ClientToken=str(uuid.uuid4()),
            )
        except ClientError as exc:
            if _code(exc) not in ("AccessDeniedException", "ValidationException") or attempt == 7:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 20.0)
    raise AssertionError("StartAttachmentUpload retries exhausted")


def _put_file(ctx, upload: dict, payload: bytes) -> None:
    """PUT the bytes to the presigned upload URL; a new bucket grant can answer 403 for a short while."""
    meta = upload["UploadMetadata"]
    delay = 2.0
    for attempt in range(6):
        request = urllib.request.Request(
            ctx.endpoint_url(meta["Url"]), data=payload, method="PUT", headers=dict(meta.get("HeadersToInclude") or {})
        )
        try:
            with urllib.request.urlopen(request, timeout=30, context=_tls(ctx.http_verify)) as resp:
                assert resp.status == 200, f"the presigned upload answered {resp.status!r}, not 200"
                return
        except urllib.error.HTTPError as exc:
            if exc.code != 403 or attempt == 5:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 20.0)


def _upload(ctx, cp, token: str, payload: bytes) -> str:
    """Upload ``payload`` as a chat file and return its id once the transcript lists it APPROVED."""
    upload = _start_upload(cp, token, len(payload))
    attachment_id = upload["AttachmentId"]
    _put_file(ctx, upload, payload)
    cp.complete_attachment_upload(ConnectionToken=token, AttachmentIds=[attachment_id], ClientToken=str(uuid.uuid4()))

    def statuses() -> list:
        found, kwargs = [], {"ConnectionToken": token, "SortOrder": "ASCENDING", "MaxResults": 100}
        while True:
            page = cp.get_transcript(**kwargs)
            found += [
                a.get("Status")
                for item in page["Transcript"]
                for a in item.get("Attachments") or []
                if a.get("AttachmentId") == attachment_id
            ]
            if not page.get("NextToken"):
                return found
            kwargs["NextToken"] = page["NextToken"]

    final = _wait_until(statuses, lambda s: bool(s) and "IN_PROGRESS" not in s, "the file's review", _budget(ctx, 120.0))
    assert final == ["APPROVED"], f"the completed file should be listed once as APPROVED, got {final!r}"
    return attachment_id


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
