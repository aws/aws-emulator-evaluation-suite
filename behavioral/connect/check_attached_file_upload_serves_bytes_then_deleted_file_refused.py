"""attached-file-upload-serves-bytes-then-deleted-file-refused."""

from __future__ import annotations

import json
import re
import time
import uuid

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "attached-file-upload-serves-bytes-then-deleted-file-refused"
GROUP = "attached-files"
SERVICES = ["connect"]

_ID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
_GONE = "ResourceNotFoundException"
_BODY = b"Delivery note: parcel left with the front desk at 14:05.\n"
_FILE = "delivery-note.txt"
_UNFOUND = rf"Failed to find resource for fileId: {_ID}"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; it returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _seconds(ctx, floor_s: float, keep_s: float) -> float:
    """How long a wait may run: the time left less ``keep_s``, never under ``floor_s``."""
    left = ctx.time_left()
    return floor_s * 3 if left is None else max(floor_s, left - keep_s)


def _until(read, done, what: str, budget_s: float):
    """Read until ``done(value)``; 1 s between reads, raising with the last value on timeout."""
    stop = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > stop:
            raise AssertionError(f"{what} not seen within {budget_s:.0f}s; last read {value!r}")
        time.sleep(1)


def _refused(call) -> tuple[str, str, int]:
    """(code, message, HTTP status) of the error ``call`` raises; a success raises instead."""
    try:
        result = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code", ""), err.get("Message", ""), exc.response["ResponseMetadata"][
            "HTTPStatusCode"
        ]
    raise AssertionError(f"expected the deleted file to be refused, got {result!r}")


def _drop_instance(ctx, connect, instance_id: str) -> None:
    """Delete the instance and read until DescribeInstance no longer finds it."""
    try:
        connect.delete_instance(InstanceId=instance_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != _GONE:
            raise
    stop = time.monotonic() + _seconds(ctx, 10.0, 15.0)
    while True:
        try:
            connect.describe_instance(InstanceId=instance_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == _GONE:
                return
            raise
        if time.monotonic() > stop:
            raise AssertionError("the deleted instance still reads back")
        time.sleep(2)


def _drop_bucket(s3, bucket: str) -> None:
    """Empty the bucket of whatever the instance stored in it, then delete it."""
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
            if keys:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": keys, "Quiet": True})
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _first_upload(connect, request: dict) -> dict:
    """StartAttachedFileUpload, retried while a just-associated attachment store propagates."""
    pause, attempt = 2.0, 0
    while True:
        attempt += 1
        try:
            return connect.start_attached_file_upload(**request, ClientToken=str(uuid.uuid4()))
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidRequestException" or attempt >= 8:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 16.0)


def _park_flow(queue_arn: str) -> str:
    """Flow content that sets ``queue_arn`` as the target and leaves the contact waiting there."""
    hangup = {"Identifier": "hangup", "Type": "DisconnectParticipant", "Parameters": {},
              "Transitions": {}}
    return json.dumps({
        "Version": "2019-10-30",
        "StartAction": "target",
        "Actions": [
            {
                "Identifier": "target",
                "Type": "UpdateContactTargetQueue",
                "Parameters": {"QueueId": queue_arn},
                "Transitions": {
                    "NextAction": "wait",
                    "Errors": [{"NextAction": "hangup", "ErrorType": "NoMatchingError"}],
                },
            },
            {
                "Identifier": "wait",
                "Type": "TransferContactToQueue",
                "Parameters": {},
                "Transitions": {
                    "NextAction": "hangup",
                    "Errors": [
                        {"NextAction": "hangup", "ErrorType": "QueueAtCapacity"},
                        {"NextAction": "hangup", "ErrorType": "NoMatchingError"},
                    ],
                },
            },
            hangup,
        ],
    })


@tags(
    "axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes",
    "concern:representation", "plane:data", "dp:endpoint",
)
def run(ctx) -> None:
    """A file uploaded to a task's attachment URL and completed reads back with its bytes and
    metadata; once DeleteAttachedFile succeeds, GetAttachedFile and BatchGetAttachedFileMetadata
    report it not found and its download URL no longer serves the bytes.
    """
    connect = ctx.client("connect")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-att-")
    where = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}
    }
    s3.create_bucket(Bucket=bucket, **where)
    ctx.on_cleanup(lambda b=bucket: _drop_bucket(s3, b))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    made = connect.create_instance(
        IdentityManagementType="CONNECT_MANAGED",
        InstanceAlias=ctx.unique_name("sim2real-afu-"),
        InboundCallsEnabled=True,
        OutboundCallsEnabled=False,
        Tags={"sim2real": CHECK},
    )
    instance_id = made["Id"]
    ctx.on_cleanup(lambda iid=instance_id: _drop_instance(ctx, connect, iid))
    assert re.fullmatch(_ID, instance_id), f"CreateInstance Id has shape {instance_id!r}"
    status = _until(
        lambda: connect.describe_instance(InstanceId=instance_id)["Instance"]["InstanceStatus"],
        lambda s: s in ("ACTIVE", "CREATION_FAILED"),
        "a terminal instance status",
        _seconds(ctx, 120.0, 200.0),
    )
    assert status == "ACTIVE", f"instance settled in {status!r}, expected ACTIVE"

    assoc = connect.associate_instance_storage_config(
        InstanceId=instance_id,
        ResourceType="ATTACHMENTS",
        StorageConfig={
            "StorageType": "S3",
            "S3Config": {"BucketName": bucket, "BucketPrefix": "attachments"},
        },
        ClientToken=str(uuid.uuid4()),
    )
    association_id = assoc["AssociationId"]
    ctx.on_cleanup(
        _teardown(
            lambda: connect.disassociate_instance_storage_config(
                InstanceId=instance_id, AssociationId=association_id, ResourceType="ATTACHMENTS"
            ),
            _GONE,
        )
    )
    assert re.fullmatch(r"[0-9a-f]{64}", association_id), (
        f"storage AssociationId has shape {association_id!r}"
    )

    hours_id = connect.create_hours_of_operation(
        InstanceId=instance_id,
        Name=ctx.unique_name("sim2real-hrs-"),
        TimeZone="UTC",
        Config=[{"Day": "WEDNESDAY", "StartTime": {"Hours": 7, "Minutes": 0},
                 "EndTime": {"Hours": 19, "Minutes": 0}}],
        Tags={"sim2real": CHECK},
    )["HoursOfOperationId"]
    ctx.on_cleanup(
        _teardown(
            lambda: connect.delete_hours_of_operation(
                InstanceId=instance_id, HoursOfOperationId=hours_id
            ),
            _GONE,
        )
    )
    assert re.fullmatch(_ID, hours_id), f"HoursOfOperationId has shape {hours_id!r}"

    queue = connect.create_queue(
        InstanceId=instance_id,
        Name=ctx.unique_name("sim2real-que-"),
        HoursOfOperationId=hours_id,
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(
        _teardown(
            lambda: connect.delete_queue(InstanceId=instance_id, QueueId=queue["QueueId"]), _GONE
        )
    )
    assert re.fullmatch(_ID, queue["QueueId"]), f"QueueId has shape {queue['QueueId']!r}"

    flow_id = connect.create_contact_flow(
        InstanceId=instance_id,
        Name=ctx.unique_name("sim2real-park-"),
        Type="CONTACT_FLOW",
        Content=_park_flow(queue["QueueArn"]),
        Tags={"sim2real": CHECK},
    )["ContactFlowId"]
    ctx.on_cleanup(
        _teardown(
            lambda: connect.delete_contact_flow(InstanceId=instance_id, ContactFlowId=flow_id),
            _GONE,
        )
    )
    assert re.fullmatch(_ID, flow_id), f"ContactFlowId has shape {flow_id!r}"

    task_id = connect.start_task_contact(
        InstanceId=instance_id,
        ContactFlowId=flow_id,
        Name="Delivery follow-up",
        ClientToken=str(uuid.uuid4()),
    )["ContactId"]
    ctx.on_cleanup(
        _teardown(
            lambda: connect.stop_contact(InstanceId=instance_id, ContactId=task_id),
            "ContactNotFoundException",
        )
    )
    assert re.fullmatch(_ID, task_id), f"StartTaskContact ContactId has shape {task_id!r}"
    contact_arn = connect.describe_contact(InstanceId=instance_id, ContactId=task_id)["Contact"]["Arn"]
    arn_shape = (
        rf"arn:aws[a-z-]*:connect:{re.escape(ctx.region)}:{ctx.account}:"
        rf"instance/{instance_id}/contact/{task_id}"
    )
    assert re.fullmatch(arn_shape, contact_arn), f"the task contact Arn has shape {contact_arn!r}"

    started = _first_upload(
        connect,
        dict(
            InstanceId=instance_id,
            FileName=_FILE,
            FileSizeInBytes=len(_BODY),
            FileUseCaseType="ATTACHMENT",
            AssociatedResourceArn=contact_arn,
            UrlExpiryInSeconds=300,
            Tags={"sim2real": CHECK},
        ),
    )
    file_id = started["FileId"]
    ctx.on_cleanup(
        _teardown(
            lambda: connect.delete_attached_file(
                InstanceId=instance_id, FileId=file_id, AssociatedResourceArn=contact_arn
            ),
            _GONE,
        )
    )
    assert re.fullmatch(_ID, file_id), f"FileId has shape {file_id!r}"
    file_arn = rf"arn:aws[a-z-]*:connect:{re.escape(ctx.region)}:{ctx.account}:instance/{instance_id}/file/{file_id}"
    assert re.fullmatch(file_arn, started["FileArn"]), f"FileArn has shape {started['FileArn']!r}"
    assert started["FileStatus"] == "PROCESSING", (
        f"a file not yet uploaded has status {started['FileStatus']!r}, expected PROCESSING"
    )
    upload = started["UploadUrlMetadata"]
    sent = _until(
        lambda: requests.put(
            ctx.endpoint_url(upload["Url"]),
            data=_BODY,
            headers=upload.get("HeadersToInclude", {}),
            verify=ctx.http_verify,
            timeout=60,
        ),
        lambda r: r.status_code != 403,
        "the upload URL accepting the PUT once the store's access propagates",
        min(_seconds(ctx, 30.0, 150.0), 120.0),
    )
    assert sent.status_code == 200, f"PUT to the upload URL answered {sent.status_code}: {sent.text[:300]!r}"

    connect.complete_attached_file_upload(
        InstanceId=instance_id, FileId=file_id, AssociatedResourceArn=contact_arn
    )
    final = _until(
        lambda: connect.get_attached_file(
            InstanceId=instance_id, FileId=file_id, AssociatedResourceArn=contact_arn
        ),
        lambda f: f["FileStatus"] in ("APPROVED", "REJECTED", "FAILED"),
        "a terminal file status",
        _seconds(ctx, 30.0, 120.0),
    )
    assert final["FileStatus"] == "APPROVED", f"the completed upload settled as {final['FileStatus']!r}"
    meta = (final["FileId"], final["FileName"], final["FileSizeInBytes"],
            final["FileUseCaseType"], final["AssociatedResourceArn"])
    assert meta == (file_id, _FILE, len(_BODY), "ATTACHMENT", contact_arn), (
        f"GetAttachedFile describes the file as {meta!r}"
    )
    download_url = ctx.endpoint_url(final["DownloadUrlMetadata"]["Url"])
    fetched = requests.get(download_url, verify=ctx.http_verify, timeout=60)
    assert fetched.status_code == 200, f"the download URL answered {fetched.status_code}"
    assert fetched.content == _BODY, f"the download URL served {fetched.content[:120]!r}"

    never = str(uuid.uuid4())
    batch = connect.batch_get_attached_file_metadata(
        InstanceId=instance_id, FileIds=[file_id, never], AssociatedResourceArn=contact_arn
    )
    files = [(f["FileId"], f["FileStatus"], f["FileName"]) for f in batch["Files"]]
    assert files == [(file_id, "APPROVED", _FILE)], f"BatchGetAttachedFileMetadata files: {files!r}"
    errors = [(e.get("FileId"), e.get("ErrorCode"), e.get("ErrorMessage")) for e in batch["Errors"]]
    assert [(f, c) for f, c, _ in errors] == [(never, "404")], (
        f"BatchGetAttachedFileMetadata errors for a never-issued id: {errors!r}"
    )
    assert re.fullmatch(_UNFOUND, errors[0][2] or "") and never in errors[0][2], (
        f"the never-issued id's ErrorMessage is {errors[0][2]!r}"
    )

    deleted = connect.delete_attached_file(
        InstanceId=instance_id, FileId=file_id, AssociatedResourceArn=contact_arn
    )
    assert deleted["ResponseMetadata"]["HTTPStatusCode"] == 200, (
        f"DeleteAttachedFile answered {deleted['ResponseMetadata']['HTTPStatusCode']!r}"
    )
    after = _refused(
        lambda: connect.get_attached_file(
            InstanceId=instance_id, FileId=file_id, AssociatedResourceArn=contact_arn
        )
    )
    missing = ("ResourceNotFoundException", "Resource not found", 404)
    assert after == missing, f"GetAttachedFile on the deleted file answered {after!r}"
    gone = connect.batch_get_attached_file_metadata(
        InstanceId=instance_id, FileIds=[file_id], AssociatedResourceArn=contact_arn
    )
    assert gone["Files"] == [], f"BatchGetAttachedFileMetadata still lists {gone['Files']!r}"
    gone_errors = [(e.get("FileId"), e.get("ErrorCode")) for e in gone["Errors"]]
    assert gone_errors == [(file_id, "404")], (
        f"BatchGetAttachedFileMetadata errors for the deleted id: {gone_errors!r}"
    )
    gone_message = gone["Errors"][0].get("ErrorMessage") or ""
    assert re.fullmatch(_UNFOUND, gone_message) and file_id in gone_message, (
        f"the deleted id's ErrorMessage is {gone_message!r}"
    )
    stale = _until(
        lambda: requests.get(download_url, verify=ctx.http_verify, timeout=60),
        lambda r: r.status_code != 200,
        "the deleted file's download URL refusing",
        _seconds(ctx, 30.0, 90.0),
    )
    assert stale.content != _BODY, "the deleted file's download URL still serves its bytes"
    again = _refused(
        lambda: connect.delete_attached_file(
            InstanceId=instance_id, FileId=file_id, AssociatedResourceArn=contact_arn
        )
    )
    assert again == missing, f"a second DeleteAttachedFile answered {again!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
