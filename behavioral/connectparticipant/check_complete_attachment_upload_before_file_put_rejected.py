"""complete-attachment-upload-before-file-put-rejected."""
from __future__ import annotations

import json
import time
import urllib.error
import urllib.request
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "complete-attachment-upload-before-file-put-rejected"
GROUP = "chat-attachments"
SERVICES = ["connectparticipant"]

#: CompleteAttachmentUpload's answer for an attachment whose bytes were never PUT.
_NOT_UPLOADED = ("ValidationException", "Specified request parameter(s) are invalid.")


@tags(
    "axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "dp:endpoint",
    "plane:data"
)
def run(ctx) -> None:
    """After one file completes normally, CompleteAttachmentUpload refuses a started attachment whose bytes
    were never PUT and lists nothing for it; once they are PUT, the same completion lists it APPROVED.

    Reference: https://docs.aws.amazon.com/connect-participant/latest/APIReference/API_CompleteAttachmentUpload.html
    """
    connect = ctx.client("connect")
    cp = ctx.client("connectparticipant")
    bucket = _attachment_bucket(ctx)
    instance_id = _new_instance(ctx, connect)
    _allow_attachments(connect, instance_id, bucket)
    token = _join_chat(connect, cp, instance_id, _greeting_flow(ctx, connect, instance_id))

    first = _upload_file(ctx, cp, token, "welcome.txt", f"first file {uuid.uuid4()}".encode())
    _complete(cp, token, first)

    body = f"attachment body {uuid.uuid4()}".encode()
    started = _begin_upload(cp, token, "receipt.txt", len(body))
    attachment_id = started["AttachmentId"]

    refused = _refusal(
        lambda: cp.complete_attachment_upload(
            AttachmentIds=[attachment_id], ClientToken=str(uuid.uuid4()), ConnectionToken=token
        )
    )
    assert refused == _NOT_UPLOADED, f"expected {_NOT_UPLOADED!r} before the file was PUT, got {refused!r}"
    early = [
        a for i in _transcript(cp, token) for a in (i.get("Attachments") or []) if a.get("AttachmentId") == attachment_id
    ]
    assert early == [], f"a refused completion listed the attachment in the transcript: {early!r}"

    put = _put_bytes(ctx, started["UploadMetadata"], body)
    assert put[0] in (200, 204), f"pre-signed upload of receipt.txt answered {put!r}"
    _complete(cp, token, attachment_id)

    def listed(items):
        return [a for i in items for a in (i.get("Attachments") or []) if a.get("AttachmentId") == attachment_id]

    entries = listed(
        _settle(
            lambda: _transcript(cp, token),
            lambda items: any(a.get("Status") in ("APPROVED", "REJECTED") for a in listed(items)),
            "the completed attachment with a final status in the transcript",
        )
    )
    assert [(a.get("AttachmentName"), a.get("Status")) for a in entries] == [("receipt.txt", "APPROVED")], (
        f"expected one APPROVED receipt.txt entry for the completed attachment, got {entries!r}"
    )


def _refusal(call):
    """``(code, message)`` of the error ``call`` raises; a success fails the check."""
    try:
        result = call()
    except ClientError as err:
        return err.response["Error"]["Code"], err.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, but the call succeeded with {result!r}")


def _settle(read, done, what, budget_s=120.0):
    """Poll ``read`` until ``done`` holds on its value; raise naming ``what`` when it never does."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not appear within {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _transcript(cp, token):
    """Every item of the chat's transcript, oldest first, across pages."""
    items, kwargs = [], {"ConnectionToken": token, "SortOrder": "ASCENDING", "MaxResults": 100}
    while True:
        page = cp.get_transcript(**kwargs)
        items.extend(page.get("Transcript", []))
        if not page.get("NextToken"):
            return items
        kwargs["NextToken"] = page["NextToken"]


def _retire_instance(connect, instance_id, budget_s=300.0):
    """Delete the instance and wait until DescribeInstance no longer finds it."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            connect.delete_instance(InstanceId=instance_id)
            break
        except ClientError as err:
            code = err.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            # A just-created instance answers InvalidRequestException until it settles.
            if code != "InvalidRequestException" or time.monotonic() > deadline:
                raise
            time.sleep(2)
    while True:
        try:
            connect.describe_instance(InstanceId=instance_id)
        except ClientError as err:
            if err.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"Connect instance still present {budget_s:.0f}s after DeleteInstance")
        time.sleep(2)


def _new_instance(ctx, connect):
    """A CONNECT_MANAGED instance of this check's own, ACTIVE, deleted at the end."""
    instance_id = connect.create_instance(
        IdentityManagementType="CONNECT_MANAGED",
        InstanceAlias=ctx.unique_name("sim2real-cpup-").lower()[:45],
        InboundCallsEnabled=True,
        OutboundCallsEnabled=False,
        Tags={"sim2real": CHECK},
    )["Id"]
    ctx.on_cleanup(lambda iid=instance_id: _retire_instance(connect, iid))
    status = _settle(
        lambda: connect.describe_instance(InstanceId=instance_id)["Instance"]["InstanceStatus"],
        lambda s: s != "CREATION_IN_PROGRESS",
        "the instance leaving CREATION_IN_PROGRESS",
        budget_s=300.0,
    )
    assert status == "ACTIVE", f"Connect instance ended {status!r}, expected ACTIVE"
    return instance_id


def _greeting_flow(ctx, connect, instance_id):
    """A published flow that greets the customer and ends its own part; the chat stays open."""
    greet, leave = str(uuid.uuid4()), str(uuid.uuid4())
    content = {
        "Version": "2019-10-30",
        "StartAction": greet,
        "Actions": [
            {
                "Identifier": greet,
                "Type": "MessageParticipant",
                "Parameters": {"Text": "Welcome to the chat."},
                "Transitions": {"NextAction": leave, "Errors": [], "Conditions": []},
            },
            {"Identifier": leave, "Type": "DisconnectParticipant", "Parameters": {}, "Transitions": {}},
        ],
    }
    return connect.create_contact_flow(
        InstanceId=instance_id,
        Name=ctx.unique_name("sim2real-cpup-flow-"),
        Type="CONTACT_FLOW",
        Content=json.dumps(content),
        Tags={"sim2real": CHECK},
    )["ContactFlowId"]


def _join_chat(connect, cp, instance_id, flow_id, **chat_options):
    """Start a chat on the flow and return the customer's connection token."""
    chat = connect.start_chat_contact(
        InstanceId=instance_id,
        ContactFlowId=flow_id,
        ParticipantDetails={"DisplayName": "Customer"},
        ChatDurationInMinutes=60,
        **chat_options,
    )
    joined = cp.create_participant_connection(
        ParticipantToken=chat["ParticipantToken"], Type=["CONNECTION_CREDENTIALS"]
    )
    return joined["ConnectionCredentials"]["ConnectionToken"]


def _drain_bucket(s3, bucket):
    """Delete every object version in the bucket, then the bucket."""
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            doomed = [
                {"Key": v["Key"], "VersionId": v["VersionId"]}
                for v in page.get("Versions", []) + page.get("DeleteMarkers", [])
            ]
            if doomed:
                errors = s3.delete_objects(Bucket=bucket, Delete={"Objects": doomed, "Quiet": True}).get("Errors")
                if errors:
                    raise AssertionError(f"{len(errors)} attachment object(s) could not be deleted: {errors[:3]!r}")
        s3.delete_bucket(Bucket=bucket)
    except ClientError as err:
        if err.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _attachment_bucket(ctx):
    """A bucket of this check's own that Amazon Connect in this account may write attachments to."""
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-cpatt-").lower()[:63]
    # S3 CreateBucket refuses a LocationConstraint naming us-east-1, its default Region.
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(lambda b=bucket: _drain_bucket(s3, b))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    statement = {
        "Effect": "Allow",
        "Principal": {"Service": "connect.amazonaws.com"},
        "Action": ["s3:PutObject", "s3:GetObject", "s3:DeleteObject"],
        "Resource": f"arn:aws:s3:::{bucket}/*",
        "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
    }
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps({"Version": "2012-10-17", "Statement": [statement]}))
    return bucket


def _allow_attachments(connect, instance_id, bucket):
    """Store the instance's chat attachments in ``bucket`` and allow .txt files."""
    connect.associate_instance_storage_config(
        InstanceId=instance_id,
        ResourceType="ATTACHMENTS",
        StorageConfig={"StorageType": "S3", "S3Config": {"BucketName": bucket, "BucketPrefix": "chat-files"}},
    )
    connect.update_attached_files_configuration(
        InstanceId=instance_id,
        AttachmentScope="CHAT",
        ExtensionConfiguration={"AllowedExtensions": [{"Extension": "txt"}]},
        MaximumSizeLimitInBytes=1_048_576,
    )


def _begin_upload(cp, token, name, size):
    """StartAttachmentUpload, retried while the new attachment settings are still taking effect."""
    for attempt in range(20):
        try:
            return cp.start_attachment_upload(
                ContentType="text/plain",
                AttachmentSizeInBytes=size,
                AttachmentName=name,
                ClientToken=str(uuid.uuid4()),
                ConnectionToken=token,
            )
        except ClientError as err:
            if err.response["Error"]["Code"] not in ("AccessDeniedException", "ValidationException"):
                raise
            last = err
        time.sleep(min(2 ** attempt, 4))
    raise AssertionError(f"StartAttachmentUpload kept refusing after the instance allowed .txt files: {last!r}")


def _put_bytes(ctx, upload_metadata, body):
    """PUT the file body to the pre-signed upload URL; ``(HTTP status, S3 error code or "")``."""
    url, route_headers = ctx.endpoint_route(upload_metadata["Url"])
    headers = {**upload_metadata.get("HeadersToInclude", {}), **route_headers}
    request = urllib.request.Request(url, data=body, method="PUT", headers=headers)
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            return response.status, ""
    except urllib.error.HTTPError as err:
        reply = err.read().decode(errors="replace")
        return err.code, reply.split("<Code>")[1].split("</Code>")[0] if "<Code>" in reply else reply[:80]


def _complete(cp, token, attachment_id):
    """CompleteAttachmentUpload for bytes already PUT, retried while the upload is not yet visible."""
    for attempt in range(6):
        try:
            cp.complete_attachment_upload(
                AttachmentIds=[attachment_id], ClientToken=str(uuid.uuid4()), ConnectionToken=token
            )
            return
        except ClientError as err:
            if err.response["Error"]["Code"] != "ValidationException" or attempt == 5:
                raise
        time.sleep(min(2 ** attempt, 8))


def _upload_file(ctx, cp, token, name, body):
    """Start an attachment and PUT its bytes; the attachment id once the PUT is accepted."""
    for attempt in range(6):
        started = _begin_upload(cp, token, name, len(body))
        status, code = _put_bytes(ctx, started["UploadMetadata"], body)
        if status in (200, 204):
            return started["AttachmentId"]
        # A just-configured attachment store can refuse the first pre-signed PUTs while it propagates.
        if (status, code) != (403, "AccessDenied"):
            break
        time.sleep(min(2 ** attempt, 8))
    raise AssertionError(f"pre-signed upload of {name} answered HTTP {status} {code}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
