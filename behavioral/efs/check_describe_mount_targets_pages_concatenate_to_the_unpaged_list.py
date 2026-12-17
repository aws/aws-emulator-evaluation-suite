"""describe-mount-targets-pages-concatenate-to-the-unpaged-list."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-mount-targets-pages-concatenate-to-the-unpaged-list"
GROUP = "pagination"
SERVICES = ["efs"]

_MT_ID = re.compile(r"fsmt-[0-9a-f]{8,40}")
_PAGE_CAP = 10


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _until(read, done, what: str, budget_s: float):
    """Re-read until ``done(value)``; raise naming ``what`` and the last value on timeout."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s:.0f}s; last read {value!r}")
        time.sleep(2.0)


def _drop_mount_target(efs, mt_id: str, budget_s: float) -> None:
    """Delete a mount target and wait until a read by its id finds nothing."""
    try:
        efs.delete_mount_target(MountTargetId=mt_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "MountTargetNotFound":
            return
        raise
    deadline = time.monotonic() + budget_s
    while True:
        try:
            efs.describe_mount_targets(MountTargetId=mt_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "MountTargetNotFound":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"a mount target still reads back {budget_s:.0f}s after its delete")
        time.sleep(2.0)


def _pages(efs, fs_id: str) -> list[tuple[str | None, dict]]:
    """Each MaxItems=1 page as (Marker sent, response), following NextMarker to its end."""
    out = []
    marker = None
    for _ in range(_PAGE_CAP):
        kwargs = {"FileSystemId": fs_id, "MaxItems": 1}
        if marker is not None:
            kwargs["Marker"] = marker
        resp = efs.describe_mount_targets(**kwargs)
        out.append((marker, resp))
        marker = resp.get("NextMarker")
        if marker is None:
            return out
        assert isinstance(marker, str) and 1 <= len(marker) <= 128, (
            f"NextMarker is not a 1-128 character string: length {len(marker) if isinstance(marker, str) else marker!r}"
        )
    raise AssertionError(f"NextMarker still present after {_PAGE_CAP} pages of one mount target")


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DescribeMountTargets paged by MaxItems=1 echoes each Marker, holds one mount target per page,
    and its pages together equal the unpaged list, each target in the subnet it was created in.
    """
    efs = ctx.client("efs")
    net = ctx.network()
    zones = list(net.availability_zones)[:3]
    assert len(zones) == 3, f"the run's network offers {len(zones)} zone(s); three are needed"
    left = ctx.time_left()
    left = 900.0 if left is None else left
    wait_s = max(30.0, min(240.0, left / 5))

    token = ctx.unique_name("sim2real-efs-mpage-")
    fs_id = efs.create_file_system(
        CreationToken=token, Tags=[{"Key": "sim2real", "Value": CHECK}, {"Key": "Name", "Value": token}]
    )["FileSystemId"]
    ctx.on_cleanup(_teardown(lambda: efs.delete_file_system(FileSystemId=fs_id), "FileSystemNotFound"))
    assert re.fullmatch(r"fs-[0-9a-f]{8,40}", fs_id), f"FileSystemId has an unexpected form: {fs_id!r}"
    _until(
        lambda: efs.describe_file_systems(FileSystemId=fs_id)["FileSystems"][0]["LifeCycleState"],
        lambda s: s == "available", "file system available", wait_s,
    )

    subnet_of = {}
    for zone in zones:
        mt_id = efs.create_mount_target(FileSystemId=fs_id, SubnetId=net.subnets[zone])["MountTargetId"]
        ctx.on_cleanup(lambda m=mt_id: _drop_mount_target(efs, m, 50.0), holds_earlier=True)
        assert _MT_ID.fullmatch(mt_id), f"MountTargetId has an unexpected form: {mt_id!r}"
        subnet_of[mt_id] = net.subnets[zone]
    created = set(subnet_of)

    def _unpaged():
        resp = efs.describe_mount_targets(FileSystemId=fs_id)
        assert "NextMarker" not in resp, f"an unsized listing of three mount targets was paged: {sorted(resp)!r}"
        return {mt["MountTargetId"]: mt for mt in resp["MountTargets"]}

    whole = _until(_unpaged, lambda m: set(m) == created, "all three mount targets listed", wait_s)

    pages = _pages(efs, fs_id)
    lengths = [len(resp["MountTargets"]) for _, resp in pages]
    assert all(n <= 1 for n in lengths), f"a MaxItems=1 page held more than one mount target: {lengths!r}"
    assert len(pages) >= 3, f"three mount targets at MaxItems=1 came back in {len(pages)} page(s)"
    assert "Marker" not in pages[0][1], f"the first page echoed a Marker that was never sent: {pages[0][1].get('Marker')!r}"
    for sent, resp in pages[1:]:
        assert resp.get("Marker") == sent, f"a page echoed Marker {resp.get('Marker')!r} for the Marker sent, {sent!r}"
    ids = [mt["MountTargetId"] for _, resp in pages for mt in resp["MountTargets"]]
    assert len(ids) == len(set(ids)), f"MaxItems=1 paging returned a mount target twice: {ids!r}"
    assert set(ids) == set(whole), f"pages hold {sorted(ids)!r}, the unpaged list {sorted(whole)!r}"
    for _, resp in pages:
        for mt in resp["MountTargets"]:
            mid = mt["MountTargetId"]
            assert mt["SubnetId"] == subnet_of[mid], (
                f"{mid} pages in subnet {mt['SubnetId']!r}, created in {subnet_of[mid]!r}"
            )
            assert mt["FileSystemId"] == fs_id, f"{mid} pages under FileSystemId {mt['FileSystemId']!r}"

    for mt_id in sorted(created):
        _drop_mount_target(efs, mt_id, wait_s)
    after = _until(
        lambda: efs.describe_mount_targets(FileSystemId=fs_id, MaxItems=1),
        lambda r: r["MountTargets"] == [], "an empty mount target list after the deletes", wait_s,
    )
    assert "NextMarker" not in after, f"an empty mount target page still carries NextMarker: {sorted(after)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
