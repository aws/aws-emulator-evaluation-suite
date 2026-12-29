"""ontap-create-file-system-and-backup-tagging-refusals-are-audited-rejected."""
from __future__ import annotations

import datetime
import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ontap-create-file-system-and-backup-tagging-refusals-are-audited-rejected"
GROUP = "audit-trail"
SERVICES = ["cloudtrail", "fsx"]


def _denial(fn):
    """``(code, message, request_id)`` for the ClientError ``fn`` raises; success is a failure."""
    try:
        outcome = fn()
    except ClientError as exc:
        meta = exc.response["ResponseMetadata"]
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""), meta["RequestId"]
    raise AssertionError(f"expected a refusal and got a response instead: {outcome!r}")


def _ontap_with_tag(fsx, value: str):
    """ONTAP file systems tagged sim2real=``value`` across all pages, plus the first request id."""
    hits, first = [], None
    for page in fsx.get_paginator("describe_file_systems").paginate():
        first = first or page["ResponseMetadata"]["RequestId"]
        for fs in page["FileSystems"]:
            if any(t["Key"] == "sim2real" and t["Value"] == value for t in fs.get("Tags", [])):
                hits.append(fs["FileSystemId"])
    return hits, first


def _undo_create(fsx, value: str) -> None:
    """Delete a file system that a wrongly accepted create left under this run's tag."""
    for fs_id in _ontap_with_tag(fsx, value)[0]:
        try:
            fsx.delete_file_system(FileSystemId=fs_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "FileSystemNotFound":
                raise


def _history(ctx, ct, expected: dict[str, str], since) -> dict[str, dict]:
    """Event history records for each request id of ``expected``; raises if one never appears."""
    left = ctx.time_left()
    left = 900.0 if left is None else left
    _budget_s = max(5.0, left - 80.0)
    limit = time.monotonic() + _budget_s
    records: dict[str, dict] = {}
    wait = 2.0
    while len(records) < len(expected):
        names = {n for r, n in expected.items() if r not in records}
        for name in sorted(names):
            for page in ct.get_paginator("lookup_events").paginate(
                LookupAttributes=[{"AttributeKey": "EventName", "AttributeValue": name}],
                StartTime=since,
            ):
                for e in page["Events"]:
                    doc = json.loads(e["CloudTrailEvent"])
                    if doc.get("requestID") in expected:
                        records[doc["requestID"]] = doc
        if len(records) == len(expected):
            break
        if time.monotonic() > limit:
            lacking = sorted(expected[r] for r in expected if r not in records)
            raise AssertionError(f"after {_budget_s:.0f}s event history still lacked {lacking!r}")
        time.sleep(wait)
        wait = min(wait * 2, 15.0)
    return records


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
    """CloudTrail records a refused ONTAP CreateFileSystem in a missing subnet and a refused
    TagResource on a missing backup with their codes, messages, type, subnet and ARN, and records
    an accepted TagResource and UntagResource on an owned file system with no error code.

    Reference: https://docs.aws.amazon.com/fsx/latest/ONTAPGuide/logging-using-cloudtrail-win.html
    """
    fsx = ctx.client("fsx")
    ct = ctx.client("cloudtrail")
    since = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=2)

    net = ctx.network()
    own = ctx.unique_name("sim2real-xsvc-ontap-own")[-63:]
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

    stamp = ctx.unique_name("sim2real-xsvc-ontap")[-63:]
    subnet = "subnet-" + uuid.uuid4().hex[:17]
    backup_id = "backup-" + uuid.uuid4().hex[:17]
    backup_arn = f"arn:{fsx.meta.partition}:fsx:{ctx.region}:{ctx.account}:backup/{backup_id}"

    ctx.on_cleanup(lambda v=stamp: _undo_create(fsx, v))
    c_code, c_msg, c_rid = _denial(
        lambda: fsx.create_file_system(
            ClientRequestToken=stamp,
            FileSystemType="ONTAP",
            StorageCapacity=1024,
            SubnetIds=[subnet],
            OntapConfiguration={"DeploymentType": "SINGLE_AZ_1", "ThroughputCapacity": 128},
            Tags=[{"Key": "sim2real", "Value": stamp}],
        )
    )
    assert c_code == "InvalidNetworkSettings", f"ONTAP create in a missing subnet gave {c_code!r}"
    assert c_msg == f"The subnet ID '{subnet}' does not exist", f"create message was {c_msg!r}"

    t_code, t_msg, t_rid = _denial(
        lambda: fsx.tag_resource(ResourceARN=backup_arn, Tags=[{"Key": "sim2real", "Value": stamp}])
    )
    assert t_code == "ResourceNotFound", f"tagging a missing backup gave {t_code!r}"
    assert t_msg == f"Resource '{backup_id}' does not exist", f"tag message was {t_msg!r}"

    made, d_rid = _ontap_with_tag(fsx, stamp)
    assert made == [], f"{len(made)} file system(s) carry the refused create's tag"

    seen = _history(
        ctx,
        ct,
        {
            c_rid: "CreateFileSystem",
            t_rid: "TagResource",
            d_rid: "DescribeFileSystems",
            tag_ok_rid: "TagResource",
            untag_ok_rid: "UntagResource",
        },
        since,
    )

    created = seen[c_rid]
    assert created["eventSource"] == "fsx.amazonaws.com", f"source {created['eventSource']!r}"
    assert created.get("errorCode") == c_code, f"create errorCode {created.get('errorCode')!r}"
    assert created.get("errorMessage") == c_msg, f"create errorMessage {created.get('errorMessage')!r}"
    assert created.get("readOnly") is False, f"create readOnly={created.get('readOnly')!r}"
    sent = created.get("requestParameters") or {}
    assert sent.get("fileSystemType") == "ONTAP", f"fileSystemType {sent.get('fileSystemType')!r}"
    assert sent.get("subnetIds") == [subnet], f"subnetIds {sent.get('subnetIds')!r}"
    assert created.get("recipientAccountId") == ctx.account, "create went to another account"

    tagged = seen[t_rid]
    assert tagged["eventSource"] == "fsx.amazonaws.com", f"source {tagged['eventSource']!r}"
    assert tagged.get("errorCode") == t_code, f"tag errorCode {tagged.get('errorCode')!r}"
    assert tagged.get("errorMessage") == t_msg, f"tag errorMessage {tagged.get('errorMessage')!r}"
    assert tagged.get("readOnly") is False, f"tag readOnly={tagged.get('readOnly')!r}"
    assert (tagged.get("requestParameters") or {}).get("resourceARN") == backup_arn, (
        f"tag requestParameters {tagged.get('requestParameters')!r}"
    )
    assert tagged.get("awsRegion") == ctx.region, f"tag awsRegion {tagged.get('awsRegion')!r}"
    assert tagged.get("recipientAccountId") == ctx.account, "tag went to another account"

    described = seen[d_rid]
    assert "errorCode" not in described, f"read recorded errorCode {described['errorCode']!r}"
    assert described.get("readOnly") is True, f"read readOnly={described.get('readOnly')!r}"

    for ok_rid, ok_name in ((tag_ok_rid, "TagResource"), (untag_ok_rid, "UntagResource")):
        ok = seen[ok_rid]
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
