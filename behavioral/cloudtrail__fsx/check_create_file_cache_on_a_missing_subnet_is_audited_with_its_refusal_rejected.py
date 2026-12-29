"""create-file-cache-on-a-missing-subnet-is-audited-with-its-refusal-rejected."""
from __future__ import annotations

import datetime
import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-file-cache-on-a-missing-subnet-is-audited-with-its-refusal-rejected"
GROUP = "audit-trail"
SERVICES = ["cloudtrail", "fsx"]


def _no(fn) -> tuple[str, str, str]:
    """Code, message and request id of the refusal ``fn`` meets; an accepted call fails loudly."""
    try:
        answer = fn()
    except ClientError as exc:
        error = exc.response["Error"]
        return error["Code"], error.get("Message", ""), exc.response["ResponseMetadata"]["RequestId"]
    raise AssertionError(f"the request was accepted instead of refused: {answer!r}")


def _caches_in(ctx, fsx, subnet: str) -> tuple[list[str], str]:
    """Caches placed in ``subnet`` across every DescribeFileCaches page, and the first request id."""
    ids: list[str] = []
    first = ""
    nxt = None
    while (ctx.time_left() or 900.0) > 30:
        page = fsx.describe_file_caches(**({"NextToken": nxt} if nxt else {}))
        first = first or page["ResponseMetadata"]["RequestId"]
        ids += [c["FileCacheId"] for c in page["FileCaches"] if subnet in c.get("SubnetIds", [])]
        nxt = page.get("NextToken")
        if not nxt:
            return ids, first
    raise AssertionError("ran out of time paging DescribeFileCaches")


def _drop_caches(ctx, fsx, subnet: str) -> None:
    """Delete a cache that a wrongly accepted create placed in this run's subnet id."""
    for cache_id in _caches_in(ctx, fsx, subnet)[0]:
        try:
            fsx.delete_file_cache(FileCacheId=cache_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "FileCacheNotFound":
                raise


def _events_for(ctx, ct, ids: dict[str, str], since) -> dict[str, dict]:
    """Poll CloudTrail event history until it shows the event of each request id in ``ids``."""
    left = ctx.time_left()
    left = 900.0 if left is None else left
    _budget_s = max(5.0, left - 70.0)
    until = time.monotonic() + _budget_s
    out: dict[str, dict] = {}
    gap = 2.0
    while True:
        for name in sorted({ids[r] for r in ids if r not in out}):
            for page in ct.get_paginator("lookup_events").paginate(
                LookupAttributes=[{"AttributeKey": "EventName", "AttributeValue": name}],
                StartTime=since,
            ):
                for row in page["Events"]:
                    ev = json.loads(row["CloudTrailEvent"])
                    if ev.get("requestID") in ids:
                        out[ev["requestID"]] = ev
        if len(out) == len(ids):
            return out
        if time.monotonic() > until:
            raise AssertionError(
                f"{sorted(ids[r] for r in ids if r not in out)!r} missing from event history "
                f"after {_budget_s:.0f}s"
            )
        time.sleep(gap)
        gap = min(gap * 2, 15.0)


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
    """CloudTrail records a CreateFileCache refused with InvalidNetworkSettings for a missing subnet
    with that code, message and cache type, and records an accepted TagResource and UntagResource
    on an owned file system and the DescribeFileCaches read with no error code.

    Reference: https://docs.aws.amazon.com/fsx/latest/FileCacheGuide/logging-using-cloudtrail.html
    """
    fsx = ctx.client("fsx")
    ct = ctx.client("cloudtrail")
    since = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=2)

    net = ctx.network()
    own = ctx.unique_name("sim2real-xsvc-cache-own")[-63:]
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

    subnet = "subnet-" + uuid.uuid4().hex[:17]
    request_token = ctx.unique_name("sim2real-xsvc-cache")[-63:]

    ctx.on_cleanup(lambda s=subnet: _drop_caches(ctx, fsx, s))
    code, message, create_rid = _no(
        lambda: fsx.create_file_cache(
            ClientRequestToken=request_token,
            FileCacheType="LUSTRE",
            FileCacheTypeVersion="2.12",
            StorageCapacity=1200,
            SubnetIds=[subnet],
            LustreConfiguration={
                "PerUnitStorageThroughput": 1000,
                "DeploymentType": "CACHE_1",
                "MetadataConfiguration": {"StorageCapacity": 2400},
            },
            Tags=[{"Key": "sim2real", "Value": request_token}],
        )
    )
    assert code == "InvalidNetworkSettings", f"CreateFileCache in a missing subnet gave {code!r}"
    assert message == f"The subnet ID '{subnet}' does not exist", f"message was {message!r}"

    placed, read_rid = _caches_in(ctx, fsx, subnet)
    assert placed == [], f"{len(placed)} cache(s) sit in the subnet the refused create named"

    trail = _events_for(
        ctx,
        ct,
        {
            create_rid: "CreateFileCache",
            read_rid: "DescribeFileCaches",
            tag_ok_rid: "TagResource",
            untag_ok_rid: "UntagResource",
        },
        since,
    )

    ev = trail[create_rid]
    assert ev["eventSource"] == "fsx.amazonaws.com", f"eventSource {ev['eventSource']!r}"
    assert ev["eventName"] == "CreateFileCache", f"eventName {ev['eventName']!r}"
    assert ev.get("errorCode") == code, f"recorded errorCode {ev.get('errorCode')!r}, API {code!r}"
    assert ev.get("errorMessage") == message, f"recorded errorMessage {ev.get('errorMessage')!r}"
    assert ev.get("readOnly") is False, f"CreateFileCache recorded readOnly={ev.get('readOnly')!r}"
    sent = ev.get("requestParameters") or {}
    assert sent.get("fileCacheType") == "LUSTRE", f"fileCacheType {sent.get('fileCacheType')!r}"
    assert sent.get("subnetIds") == [subnet], f"subnetIds {sent.get('subnetIds')!r}"
    assert ev.get("recipientAccountId") == ctx.account, "recipientAccountId is another account"

    rd = trail[read_rid]
    assert "errorCode" not in rd, f"the successful read was recorded with {rd['errorCode']!r}"
    assert rd.get("readOnly") is True, f"DescribeFileCaches recorded readOnly={rd.get('readOnly')!r}"

    for ok_rid, ok_name in ((tag_ok_rid, "TagResource"), (untag_ok_rid, "UntagResource")):
        ok = trail[ok_rid]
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
