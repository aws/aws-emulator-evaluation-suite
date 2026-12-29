"""create-backup-of-a-missing-file-system-is-audited-with-its-refusal-rejected."""
from __future__ import annotations

import datetime
import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-backup-of-a-missing-file-system-is-audited-with-its-refusal-rejected"
GROUP = "audit-trail"
SERVICES = ["cloudtrail", "fsx"]

_FSX_SOURCE = "fsx.amazonaws.com"


def _refusal(fn) -> tuple[str, str, str]:
    """(code, message, request id) of the refusal ``fn`` raises; a success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", ""), exc.response["ResponseMetadata"]["RequestId"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _await_events(ctx, ct, wanted: dict[str, str], since) -> dict[str, dict]:
    """Poll event history until each request id in ``wanted`` (id -> event name) has its event."""
    left = ctx.time_left()
    left = 900.0 if left is None else left
    _budget_s = max(5.0, left - 60.0)
    deadline = time.monotonic() + _budget_s
    found: dict[str, dict] = {}
    pause = 2.0
    while True:
        for rid, name in wanted.items():
            if rid in found:
                continue
            pages = ct.get_paginator("lookup_events").paginate(
                LookupAttributes=[{"AttributeKey": "EventName", "AttributeValue": name}],
                StartTime=since,
            )
            for page in pages:
                for raw in page["Events"]:
                    ev = json.loads(raw["CloudTrailEvent"])
                    if ev.get("requestID") == rid:
                        found[rid] = ev
        if len(found) == len(wanted):
            return found
        if time.monotonic() > deadline:
            missing = sorted(wanted[r] for r in wanted if r not in found)
            raise AssertionError(
                f"event history never showed the {missing!r} call(s) within {_budget_s:.0f}s"
            )
        time.sleep(pause)
        pause = min(pause * 2, 15.0)


def _drop_backups_of(fsx, fs_id: str) -> None:
    """Delete any backup recorded against ``fs_id``, which only a wrongly accepted create makes."""
    found = fsx.describe_backups(Filters=[{"Name": "file-system-id", "Values": [fs_id]}])
    for backup in found["Backups"]:
        try:
            fsx.delete_backup(BackupId=backup["BackupId"])
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "BackupNotFound":
                raise


def _fs_or_none(fsx, fs_id: str) -> dict | None:
    """The file system ``fs_id`` as DescribeFileSystems returns it, or None once it is gone."""
    try:
        listed = fsx.describe_file_systems(FileSystemIds=[fs_id])["FileSystems"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "FileSystemNotFound":
            return None
        raise
    return listed[0] if listed else None


def _poll_fs(ctx, fsx, fs_id: str, settled) -> dict | None:
    """Poll the file system until ``settled`` accepts what it reads, within the time left."""
    left = ctx.time_left()
    left = 1500.0 if left is None else left
    _budget_s = max(5.0, left - 20.0)
    deadline = time.monotonic() + _budget_s
    pause = 2.0
    while True:
        fs = _fs_or_none(fsx, fs_id)
        if settled(fs):
            return fs
        if time.monotonic() > deadline:
            state = fs["Lifecycle"] if fs else None
            raise AssertionError(f"file system {fs_id} was {state!r} after {_budget_s:.0f}s")
        time.sleep(pause)
        pause = min(pause * 2, 15.0)


def _retire_fs(ctx, fsx, fs_id: str) -> None:
    """Delete the file system once it has left CREATING, then wait until it is gone."""
    fs = _poll_fs(ctx, fsx, fs_id, lambda f: f is None or f["Lifecycle"] != "CREATING")
    if fs is not None and fs["Lifecycle"] != "DELETING":
        try:
            fsx.delete_file_system(FileSystemId=fs_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "FileSystemNotFound":
                raise
    _poll_fs(ctx, fsx, fs_id, lambda f: f is None)


def _tags_on(ctx, fsx, arn: str, settled) -> list[dict]:
    """The resource's tags once ``settled`` accepts them, retried briefly for propagation."""
    deadline = time.monotonic() + min(60.0, max(5.0, (ctx.time_left() or 900.0) - 60.0))
    while True:
        held = fsx.list_tags_for_resource(ResourceARN=arn)["Tags"]
        if settled(held) or time.monotonic() > deadline:
            return held
        time.sleep(1)


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CloudTrail records a CreateBackup refused with FileSystemNotFound for a missing file system
    with that code and message, and records an accepted TagResource and UntagResource on an owned
    file system and the DescribeBackups read with no error code.

    Reference: https://docs.aws.amazon.com/fsx/latest/WindowsGuide/logging-using-cloudtrail.html
    """
    fsx = ctx.client("fsx")
    ct = ctx.client("cloudtrail")
    since = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=2)

    net = ctx.network()
    own = ctx.unique_name("sim2real-xsvc-bk-own")[-63:]
    made_fs = fsx.create_file_system(
        ClientRequestToken=own,
        FileSystemType="LUSTRE",
        StorageCapacity=1200,
        SubnetIds=net.subnet_ids[:1],
        SecurityGroupIds=[net.security_group_id],
        LustreConfiguration={"DeploymentType": "SCRATCH_2"},
        Tags=[{"Key": "sim2real", "Value": own}],
    )["FileSystem"]
    own_fs, own_arn = made_fs["FileSystemId"], made_fs["ResourceARN"]
    ctx.on_cleanup(lambda: _retire_fs(ctx, fsx, own_fs))
    probe_tag = {"Key": "audit-probe", "Value": own}
    tag_ok_rid = fsx.tag_resource(ResourceARN=own_arn, Tags=[probe_tag])["ResponseMetadata"][
        "RequestId"
    ]
    held = _tags_on(ctx, fsx, own_arn, lambda ts: probe_tag in ts)
    assert probe_tag in held, f"TagResource on the owned file system left tags {held!r}"
    untag_ok_rid = fsx.untag_resource(ResourceARN=own_arn, TagKeys=["audit-probe"])[
        "ResponseMetadata"
    ]["RequestId"]
    held = _tags_on(ctx, fsx, own_arn, lambda ts: all(t["Key"] != "audit-probe" for t in ts))
    assert all(t["Key"] != "audit-probe" for t in held), f"UntagResource left tags {held!r}"

    missing_fs = "fs-" + uuid.uuid4().hex[:17]
    token = ctx.unique_name("sim2real-xsvc-bk")[-63:]

    ctx.on_cleanup(lambda f=missing_fs: _drop_backups_of(fsx, f))
    code, msg, refused_rid = _refusal(
        lambda: fsx.create_backup(
            FileSystemId=missing_fs,
            ClientRequestToken=token,
            Tags=[{"Key": "sim2real", "Value": token}],
        )
    )
    assert code == "FileSystemNotFound", f"CreateBackup on a missing file system gave {code!r}"
    assert msg == f"File system '{missing_fs}' does not exist.", f"refusal message was {msg!r}"

    listed = fsx.describe_backups(Filters=[{"Name": "file-system-id", "Values": [missing_fs]}])
    read_rid = listed["ResponseMetadata"]["RequestId"]
    assert listed["Backups"] == [], (
        f"a refused CreateBackup left backups behind: {[b.get('BackupId') for b in listed['Backups']]!r}"
    )

    events = _await_events(
        ctx,
        ct,
        {
            refused_rid: "CreateBackup",
            read_rid: "DescribeBackups",
            tag_ok_rid: "TagResource",
            untag_ok_rid: "UntagResource",
        },
        since,
    )

    write = events[refused_rid]
    assert write["eventSource"] == _FSX_SOURCE, f"eventSource was {write['eventSource']!r}"
    assert write["eventName"] == "CreateBackup", f"eventName was {write['eventName']!r}"
    assert write.get("errorCode") == code, (
        f"the refused call was recorded with errorCode {write.get('errorCode')!r}, API said {code!r}"
    )
    assert write.get("errorMessage") == msg, (
        f"recorded errorMessage {write.get('errorMessage')!r}, API said {msg!r}"
    )
    assert write.get("readOnly") is False, f"CreateBackup recorded readOnly={write.get('readOnly')!r}"
    params = write.get("requestParameters") or {}
    assert params.get("fileSystemId") == missing_fs, (
        f"requestParameters.fileSystemId was {params.get('fileSystemId')!r}, sent {missing_fs!r}"
    )
    assert params.get("clientRequestToken") == token, (
        f"requestParameters.clientRequestToken was {params.get('clientRequestToken')!r}, sent {token!r}"
    )
    assert write.get("awsRegion") == ctx.region, f"awsRegion was {write.get('awsRegion')!r}"
    assert write.get("recipientAccountId") == ctx.account, "recipientAccountId is not this account"

    read = events[read_rid]
    assert read["eventSource"] == _FSX_SOURCE, f"read eventSource was {read['eventSource']!r}"
    assert "errorCode" not in read, f"the successful read was recorded with {read.get('errorCode')!r}"
    assert read.get("readOnly") is True, f"DescribeBackups recorded readOnly={read.get('readOnly')!r}"

    for ok_rid, ok_name in ((tag_ok_rid, "TagResource"), (untag_ok_rid, "UntagResource")):
        ok = events[ok_rid]
        assert ok["eventSource"] == "fsx.amazonaws.com", f"{ok_name} source {ok['eventSource']!r}"
        assert ok["eventName"] == ok_name, f"eventName {ok['eventName']!r}, expected {ok_name!r}"
        assert "errorCode" not in ok, f"the accepted {ok_name} recorded {ok['errorCode']!r}"
        assert "errorMessage" not in ok, f"the accepted {ok_name} recorded an errorMessage"
        assert ok.get("readOnly") is False, f"{ok_name} recorded readOnly={ok.get('readOnly')!r}"
        assert (ok.get("requestParameters") or {}).get("resourceARN") == own_arn, (
            f"{ok_name} recorded requestParameters {ok.get('requestParameters')!r}"
        )
        assert ok.get("recipientAccountId") == ctx.account, f"{ok_name} went to another account"

    _retire_fs(ctx, fsx, own_fs)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
