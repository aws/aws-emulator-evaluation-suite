"""start-attachment-upload-outside-chat-file-config-rejected."""
from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-attachment-upload-outside-chat-file-config-rejected"
GROUP = "data-plane"
SERVICES = ["connectparticipant"]

#: The chat attachment size ceiling this check sets on its own instance, in bytes.
_SIZE_LIMIT = 1_048_576
_TAG = {"sim2real": "connectparticipant-attachment-limits"}


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, but the call succeeded and returned {result!r}")


def _err_code(exc: ClientError) -> str:
    return exc.response["Error"]["Code"]


def _wait_gone(read, not_found: str, what: str, budget_s: float = 300.0) -> None:
    """Poll ``read`` until it raises ``not_found``; any other error, or the budget, raises."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            read()
        except ClientError as exc:
            if _err_code(exc) == not_found:
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} still readable {budget_s:.0f}s after its delete")
        time.sleep(2)


def _drop_instance(connect, instance_id: str) -> None:
    """Delete the instance (its flows, chats and storage associations go with it) and wait it out."""
    for attempt in range(10):
        try:
            connect.delete_instance(InstanceId=instance_id)
            break
        except ClientError as exc:
            if _err_code(exc) == "ResourceNotFoundException":
                return
            # A just-created instance refuses deletion briefly while its creation settles.
            if _err_code(exc) != "InvalidRequestException" or attempt == 9:
                raise
            time.sleep(min(2 * 2**attempt, 30))
    _wait_gone(
        lambda: connect.describe_instance(InstanceId=instance_id),
        "ResourceNotFoundException",
        "Connect instance",
    )


def _drop_bucket(s3, bucket: str) -> None:
    """Empty and delete the attachment bucket once nothing writes to it any longer."""
    try:
        pages = s3.get_paginator("list_object_versions").paginate(Bucket=bucket)
        for page in pages:
            doomed = [
                {"Key": v["Key"], "VersionId": v["VersionId"]}
                for v in page.get("Versions", []) + page.get("DeleteMarkers", [])
            ]
            if doomed:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": doomed, "Quiet": True})
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if _err_code(exc) != "NoSuchBucket":
            raise


def _make_bucket(ctx, s3) -> str:
    bucket = ctx.unique_name("sim2real-cpatt-").lower()[:63]
    if ctx.region == "us-east-1":
        # S3 refuses an explicit LocationConstraint naming us-east-1, its default Region.
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(lambda b=bucket: _drop_bucket(s3, b))
    s3.put_bucket_tagging(
        Bucket=bucket, Tagging={"TagSet": [{"Key": k, "Value": v} for k, v in _TAG.items()]}
    )
    statement = {
        "Sid": "ChatAttachmentsFromThisAccount",
        "Effect": "Allow",
        "Principal": {"Service": "connect.amazonaws.com"},
        "Action": ["s3:PutObject", "s3:GetObject"],
        "Resource": f"arn:aws:s3:::{bucket}/*",
        "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
    }
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps({"Version": "2012-10-17", "Statement": [statement]}))
    return bucket


def _make_instance(ctx, connect) -> str:
    instance_id = connect.create_instance(
        IdentityManagementType="CONNECT_MANAGED",
        InstanceAlias=ctx.unique_name("sim2real-cpatt-").lower()[:45],
        InboundCallsEnabled=True,
        OutboundCallsEnabled=False,
        Tags=_TAG,
    )["Id"]
    ctx.on_cleanup(lambda i=instance_id: _drop_instance(connect, i))
    deadline = time.monotonic() + 300
    while True:
        status = connect.describe_instance(InstanceId=instance_id)["Instance"]["InstanceStatus"]
        if status != "CREATION_IN_PROGRESS":
            break
        if time.monotonic() > deadline:
            raise AssertionError("Connect instance still CREATION_IN_PROGRESS after 300s")
        time.sleep(2)
    assert status == "ACTIVE", f"Connect instance settled as {status!r}, expected 'ACTIVE'"
    return instance_id


def _queue_flow(queue_arn: str) -> str:
    """A chat flow that greets the customer and parks the contact in a queue no agent serves."""
    greet, target, transfer, end = (str(uuid.uuid5(uuid.NAMESPACE_URL, f"cpatt-{n}")) for n in range(4))
    on_error = [{"NextAction": end, "ErrorType": "NoMatchingError"}]
    actions = [
        {
            "Identifier": greet,
            "Type": "MessageParticipant",
            "Parameters": {"Text": "Thanks for reaching out."},
            "Transitions": {"NextAction": target, "Errors": on_error, "Conditions": []},
        },
        {
            "Identifier": target,
            "Type": "UpdateContactTargetQueue",
            "Parameters": {"QueueId": queue_arn},
            "Transitions": {"NextAction": transfer, "Errors": on_error, "Conditions": []},
        },
        {
            "Identifier": transfer,
            "Type": "TransferContactToQueue",
            "Parameters": {},
            "Transitions": {
                "NextAction": end,
                "Errors": [
                    {"NextAction": end, "ErrorType": "QueueAtCapacity"},
                    {"NextAction": end, "ErrorType": "NoMatchingError"},
                ],
                "Conditions": [],
            },
        },
        {"Identifier": end, "Type": "DisconnectParticipant", "Parameters": {}, "Transitions": {}},
    ]
    return json.dumps({"Version": "2019-10-30", "StartAction": greet, "Actions": actions})


def _standard_queue_arn(connect, instance_id: str) -> str:
    queues = [
        q
        for page in connect.get_paginator("list_queues").paginate(InstanceId=instance_id, QueueTypes=["STANDARD"])
        for q in page["QueueSummaryList"]
    ]
    assert queues, "a new Connect instance listed no STANDARD queue"
    return sorted(queues, key=lambda q: q["Name"])[0]["Arn"]


def _put_bytes(ctx, upload_meta: dict, body: bytes) -> tuple:
    """PUT ``body`` to the pre-signed upload URL with the headers it asks for: (status, S3 code)."""
    import re

    import requests

    url = ctx.endpoint_url(upload_meta["Url"])
    for attempt in range(8):
        prepared = requests.Request(
            "PUT", url, data=body, headers=dict(upload_meta.get("HeadersToInclude", {}))
        ).prepare()
        # The signature covers the query string as issued, so it is sent without re-quoting.
        prepared.url = url
        with requests.Session() as http:
            resp = http.send(prepared, verify=ctx.http_verify, timeout=30)
        found = re.search(r"<Code>([^<]+)</Code>", resp.text)
        s3_code = found.group(1) if found else None
        # The URL is signed by the instance's service role, whose access to a newly associated
        # bucket can take a short while to propagate.
        if resp.status_code != 403 or s3_code != "AccessDenied" or attempt == 7:
            return resp.status_code, s3_code
        time.sleep(min(2 * 2**attempt, 30))
    raise AssertionError("unreachable")


def _start(cp, token: str, name: str, content_type: str, size: int) -> dict:
    return cp.start_attachment_upload(
        ContentType=content_type,
        AttachmentSizeInBytes=size,
        AttachmentName=name,
        ClientToken=str(uuid.uuid4()),
        ConnectionToken=token,
    )


def _start_once_configured(cp, token: str, name: str) -> dict:
    """The at-limit upload, retried while the new storage and file configuration propagates."""
    for attempt in range(12):
        try:
            return _start(cp, token, name, "text/plain", _SIZE_LIMIT)
        except ClientError as exc:
            # Until the association reaches the data plane, uploads are refused outright.
            if _err_code(exc) not in ("AccessDeniedException", "ValidationException") or attempt == 11:
                raise
        time.sleep(min(2 * 2**attempt, 30))
    raise AssertionError("unreachable")


def _all_items(cp, token: str) -> list:
    """The whole transcript, page by page until no NextToken comes back."""
    out, req = [], {"ConnectionToken": token, "MaxResults": 100}
    for _ in range(20):
        resp = cp.get_transcript(**req)
        out.extend(resp["Transcript"])
        token_next = resp.get("NextToken")
        if not token_next:
            return out
        req["NextToken"] = token_next
    raise AssertionError("transcript paging did not end within 20 pages")


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """With chat attachments capped at a size and allowed only as .txt, StartAttachmentUpload accepts
    a .txt at exactly the cap, refuses one byte over it and refuses another extension with
    ValidationException, and the transcript lists only the accepted attachment."""
    connect = ctx.client("connect")
    cp = ctx.client("connectparticipant")
    s3 = ctx.client("s3")

    bucket = _make_bucket(ctx, s3)
    instance_id = _make_instance(ctx, connect)
    flow_id = connect.create_contact_flow(
        InstanceId=instance_id,
        Name=ctx.unique_name("sim2real-cpatt-flow-"),
        Type="CONTACT_FLOW",
        Status="PUBLISHED",
        Content=_queue_flow(_standard_queue_arn(connect, instance_id)),
        Tags=_TAG,
    )["ContactFlowId"]
    connect.associate_instance_storage_config(
        InstanceId=instance_id,
        ResourceType="ATTACHMENTS",
        StorageConfig={"StorageType": "S3", "S3Config": {"BucketName": bucket, "BucketPrefix": "chat"}},
    )
    connect.update_attached_files_configuration(
        InstanceId=instance_id,
        AttachmentScope="CHAT",
        ExtensionConfiguration={"AllowedExtensions": [{"Extension": "txt"}]},
        MaximumSizeLimitInBytes=_SIZE_LIMIT,
    )
    chat = connect.start_chat_contact(
        InstanceId=instance_id,
        ContactFlowId=flow_id,
        ParticipantDetails={"DisplayName": "sim2real-visitor"},
        ChatDurationInMinutes=60,
    )
    token = cp.create_participant_connection(
        ParticipantToken=chat["ParticipantToken"], Type=["CONNECTION_CREDENTIALS"]
    )["ConnectionCredentials"]["ConnectionToken"]

    accepted_name = "sim2real-at-limit.txt"
    accepted = _start_once_configured(cp, token, accepted_name)
    accepted_id = accepted["AttachmentId"]

    over = _refusal(lambda: _start(cp, token, "sim2real-over-limit.txt", "text/plain", _SIZE_LIMIT + 1))
    assert over == ("ValidationException", _OVER_LIMIT), f"one byte over the cap answered {over!r}"

    wrong_ext = _refusal(lambda: _start(cp, token, f"sim2real-at-limit.{_UNLISTED}", "text/plain", _SIZE_LIMIT))
    assert wrong_ext == ("ValidationException", _BAD_EXTENSION), f"a .csv attachment answered {wrong_ext!r}"

    payload = (b"sim2real chat attachment at its size cap\n" * (_SIZE_LIMIT // 41 + 1))[:_SIZE_LIMIT]
    status, s3_code = _put_bytes(ctx, accepted["UploadMetadata"], payload)
    assert status == 200, f"PUT to the upload URL answered HTTP {status!r} ({s3_code!r}), expected 200"
    cp.complete_attachment_upload(AttachmentIds=[accepted_id], ClientToken=str(uuid.uuid4()), ConnectionToken=token)

    deadline = time.monotonic() + 60
    while True:
        items = _all_items(cp, token)
        attachments = [a for i in items for a in i.get("Attachments", [])]
        if any(a.get("Status") == "APPROVED" for a in attachments) or time.monotonic() > deadline:
            break
        time.sleep(2)
    listed = sorted((a["AttachmentName"], a["AttachmentId"] == accepted_id, a.get("Status")) for a in attachments)
    assert listed == [(accepted_name, True, "APPROVED")], (
        f"transcript attachments were {listed!r}; expected only the accepted upload, APPROVED"
    )


#: AWS's messages for the two refusals; the size one states the cap in whole megabytes.
_OVER_LIMIT = f"Files cannot exceed {_SIZE_LIMIT // 1_048_576} MB."
_UNLISTED = "csv"
_BAD_EXTENSION = f"The file extension .{_UNLISTED} is not supported."


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
