"""openzfs-create-file-system-and-tag-resource-refusals-are-audited-rejected."""
from __future__ import annotations

import datetime
import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "openzfs-create-file-system-and-tag-resource-refusals-are-audited-rejected"
GROUP = "audit-trail"
SERVICES = ["cloudtrail", "fsx"]


def _reject(fn) -> dict:
    """The refusal ``fn`` raises as {code, message, rid}; an accepted call raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return {
            "code": exc.response["Error"]["Code"],
            "message": exc.response["Error"].get("Message", ""),
            "rid": exc.response["ResponseMetadata"]["RequestId"],
        }
    raise AssertionError(f"AWS accepted a call it should refuse: {result!r}")


def _own_file_systems(fsx, tag_value: str) -> tuple[list[str], str]:
    """File system ids carrying sim2real=``tag_value`` on every page, and the first page's request."""
    owned: list[str] = []
    rids: list[str] = []
    for page in fsx.get_paginator("describe_file_systems").paginate():
        rids.append(page["ResponseMetadata"]["RequestId"])
        owned += [
            fs["FileSystemId"]
            for fs in page["FileSystems"]
            if {"Key": "sim2real", "Value": tag_value} in fs.get("Tags", [])
        ]
    return owned, rids[0]


def _remove_own(fsx, tag_value: str) -> None:
    """Delete what a wrongly accepted create made under this run's tag."""
    for fs_id in _own_file_systems(fsx, tag_value)[0]:
        try:
            fsx.delete_file_system(FileSystemId=fs_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "FileSystemNotFound":
                raise


def _recorded(ctx, ct, calls: dict[str, str], since) -> dict[str, dict]:
    """Wait for event history to hold the event of every request id in ``calls`` (id -> name)."""
    left = ctx.time_left()
    left = 900.0 if left is None else left
    _budget_s = max(5.0, left - 75.0)
    end = time.monotonic() + _budget_s
    got: dict[str, dict] = {}
    nap = 2.0
    while True:
        for event_name in sorted(set(calls.values())):
            if all(r in got for r, n in calls.items() if n == event_name):
                continue
            pager = ct.get_paginator("lookup_events")
            for page in pager.paginate(
                LookupAttributes=[{"AttributeKey": "EventName", "AttributeValue": event_name}],
                StartTime=since,
            ):
                for entry in page["Events"]:
                    body = json.loads(entry["CloudTrailEvent"])
                    if body.get("requestID") in calls:
                        got[body["requestID"]] = body
        if len(got) == len(calls):
            return got
        if time.monotonic() > end:
            raise AssertionError(
                f"event history held {len(got)} of {len(calls)} calls after {_budget_s:.0f}s"
            )
        time.sleep(nap)
        nap = min(nap * 2, 15.0)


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
    """CloudTrail records a refused OpenZFS CreateFileSystem in a missing subnet and a refused
    TagResource on a missing file system with their codes, messages, subnet and ARN, and records
    an accepted TagResource and UntagResource on an owned file system with no error code.

    Reference: https://docs.aws.amazon.com/fsx/latest/OpenZFSGuide/logging-using-cloudtrail-win.html
    """
    fsx = ctx.client("fsx")
    ct = ctx.client("cloudtrail")
    since = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=2)

    net = ctx.network()
    own = ctx.unique_name("sim2real-xsvc-zfs-own")[-63:]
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

    label = ctx.unique_name("sim2real-xsvc-zfs")[-63:]
    subnet = "subnet-" + uuid.uuid4().hex[:17]
    absent_fs = "fs-" + uuid.uuid4().hex[:17]
    absent_arn = f"arn:{fsx.meta.partition}:fsx:{ctx.region}:{ctx.account}:file-system/{absent_fs}"

    ctx.on_cleanup(lambda v=label: _remove_own(fsx, v))
    create = _reject(
        lambda: fsx.create_file_system(
            ClientRequestToken=label,
            FileSystemType="OPENZFS",
            StorageCapacity=64,
            SubnetIds=[subnet],
            OpenZFSConfiguration={"DeploymentType": "SINGLE_AZ_1", "ThroughputCapacity": 64},
            Tags=[{"Key": "sim2real", "Value": label}],
        )
    )
    assert create["code"] == "InvalidNetworkSettings", f"create gave {create['code']!r}"
    assert create["message"] == f"The subnet ID '{subnet}' does not exist", (
        f"create refusal message was {create['message']!r}"
    )
    leftover, describe_rid = _own_file_systems(fsx, label)
    assert leftover == [], f"the refused create left {len(leftover)} tagged file system(s)"

    tag = _reject(
        lambda: fsx.tag_resource(
            ResourceARN=absent_arn, Tags=[{"Key": "sim2real", "Value": label}]
        )
    )
    assert tag["code"] == "ResourceNotFound", f"TagResource on a missing ARN gave {tag['code']!r}"
    assert tag["message"] == f"Resource '{absent_fs}' does not exist", (
        f"TagResource refusal message was {tag['message']!r}"
    )
    read = _reject(lambda: fsx.list_tags_for_resource(ResourceARN=absent_arn))
    assert read["code"] == "ResourceNotFound", f"ListTagsForResource gave {read['code']!r}"

    events = _recorded(
        ctx,
        ct,
        {
            create["rid"]: "CreateFileSystem",
            tag["rid"]: "TagResource",
            read["rid"]: "ListTagsForResource",
            describe_rid: "DescribeFileSystems",
            tag_ok_rid: "TagResource",
            untag_ok_rid: "UntagResource",
        },
        since,
    )

    for refusal, name in ((create, "CreateFileSystem"), (tag, "TagResource")):
        ev = events[refusal["rid"]]
        assert ev["eventSource"] == "fsx.amazonaws.com", f"{name} eventSource {ev['eventSource']!r}"
        assert ev["eventName"] == name, f"eventName {ev['eventName']!r}, expected {name!r}"
        assert ev.get("errorCode") == refusal["code"], (
            f"{name} recorded errorCode {ev.get('errorCode')!r}, API said {refusal['code']!r}"
        )
        assert ev.get("errorMessage") == refusal["message"], (
            f"{name} recorded errorMessage {ev.get('errorMessage')!r}"
        )
        assert ev.get("readOnly") is False, f"{name} recorded readOnly={ev.get('readOnly')!r}"
        assert ev.get("recipientAccountId") == ctx.account, f"{name} went to another account"
        assert ev.get("awsRegion") == ctx.region, f"{name} recorded awsRegion {ev.get('awsRegion')!r}"

    zfs_params = events[create["rid"]].get("requestParameters") or {}
    assert zfs_params.get("fileSystemType") == "OPENZFS", (
        f"recorded fileSystemType {zfs_params.get('fileSystemType')!r}"
    )
    assert zfs_params.get("subnetIds") == [subnet], (
        f"recorded subnetIds {zfs_params.get('subnetIds')!r}, sent [{subnet!r}]"
    )
    tag_params = events[tag["rid"]].get("requestParameters") or {}
    assert tag_params.get("resourceARN") == absent_arn, (
        f"recorded resourceARN {tag_params.get('resourceARN')!r}, sent {absent_arn!r}"
    )
    lookup = events[read["rid"]]
    assert lookup.get("errorCode") == "ResourceNotFound", (
        f"ListTagsForResource recorded errorCode {lookup.get('errorCode')!r}"
    )
    assert lookup.get("readOnly") is True, f"ListTagsForResource readOnly={lookup.get('readOnly')!r}"
    listing = events[describe_rid]
    assert "errorCode" not in listing, f"the successful read recorded {listing['errorCode']!r}"
    assert listing.get("readOnly") is True, f"DescribeFileSystems readOnly={listing.get('readOnly')!r}"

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
