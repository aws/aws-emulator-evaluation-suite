"""describe-access-points-pages-concatenate-to-the-unpaged-list."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-access-points-pages-concatenate-to-the-unpaged-list"
GROUP = "pagination"
SERVICES = ["efs"]

_AP_ID = re.compile(r"fsap-[0-9a-f]{8,40}")
_PAGE_CAP = 12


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


def _unpaged(efs, fs_id: str) -> dict:
    """Every access point of ``fs_id`` from one request with no page size, by id."""
    resp = efs.describe_access_points(FileSystemId=fs_id)
    assert "NextToken" not in resp, f"an unsized listing of a few access points was paged: {sorted(resp)!r}"
    return {ap["AccessPointId"]: ap for ap in resp["AccessPoints"]}


def _paged(efs, fs_id: str, size: int) -> tuple[list[str], list[int]]:
    """Ids in page order and each page's length, following NextToken until it is absent."""
    ids: list[str] = []
    lengths: list[int] = []
    token = None
    for _ in range(_PAGE_CAP):
        kwargs = {"FileSystemId": fs_id, "MaxResults": size}
        if token is not None:
            kwargs["NextToken"] = token
        resp = efs.describe_access_points(**kwargs)
        lengths.append(len(resp["AccessPoints"]))
        ids.extend(ap["AccessPointId"] for ap in resp["AccessPoints"])
        token = resp.get("NextToken")
        if token is None:
            return ids, lengths
        assert isinstance(token, str) and 1 <= len(token) <= 128, (
            f"NextToken is not a 1-128 character string: length {len(token) if isinstance(token, str) else token!r}"
        )
    raise AssertionError(f"NextToken still present after {_PAGE_CAP} pages of {size}; page lengths {lengths!r}")


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DescribeAccessPoints paged by MaxResults yields pages no longer than the size whose union is
    the unpaged list with no id twice, before and after one access point is deleted.
    """
    efs = ctx.client("efs")
    left = ctx.time_left()
    left = 600.0 if left is None else left
    wait_s = max(30.0, min(180.0, left / 4))

    token = ctx.unique_name("sim2real-efs-apage-")
    fs = efs.create_file_system(
        CreationToken=token, Tags=[{"Key": "sim2real", "Value": CHECK}, {"Key": "Name", "Value": token}]
    )
    fs_id = fs["FileSystemId"]
    ctx.on_cleanup(_teardown(lambda: efs.delete_file_system(FileSystemId=fs_id), "FileSystemNotFound"))
    assert re.fullmatch(r"fs-[0-9a-f]{8,40}", fs_id), f"FileSystemId has an unexpected form: {fs_id!r}"
    _until(
        lambda: efs.describe_file_systems(FileSystemId=fs_id)["FileSystems"][0]["LifeCycleState"],
        lambda s: s == "available", "file system available", wait_s,
    )

    names = {}
    for label in ("alpha", "bravo", "charlie"):
        name = f"{token}-{label}"
        ap = efs.create_access_point(
            FileSystemId=fs_id,
            ClientToken=name[-64:],
            Tags=[{"Key": "sim2real", "Value": CHECK}, {"Key": "Name", "Value": name}],
            RootDirectory={"Path": f"/{label}"},
        )
        ap_id = ap["AccessPointId"]
        ctx.on_cleanup(_teardown(lambda a=ap_id: efs.delete_access_point(AccessPointId=a), "AccessPointNotFound"))
        assert _AP_ID.fullmatch(ap_id), f"AccessPointId has an unexpected form: {ap_id!r}"
        names[ap_id] = name
    created = set(names)

    whole = _until(lambda: _unpaged(efs, fs_id), lambda m: set(m) == created,
                   "all three access points listed", wait_s)

    for size in (1, 2):
        ids, lengths = _paged(efs, fs_id, size)
        assert all(n <= size for n in lengths), f"a page held more than MaxResults={size}: lengths {lengths!r}"
        assert len(ids) == len(set(ids)), f"MaxResults={size} paging returned an id twice: {ids!r}"
        assert set(ids) == set(whole), (
            f"MaxResults={size} pages hold {sorted(ids)!r}, the unpaged list holds {sorted(whole)!r}"
        )
        assert len(lengths) > 1, f"three access points at MaxResults={size} came back in one page"

    for ap_id, ap in whole.items():
        assert ap["Name"] == names[ap_id], f"{ap_id} lists Name {ap.get('Name')!r}, created as {names[ap_id]!r}"
        assert ap["FileSystemId"] == fs_id, f"{ap_id} lists FileSystemId {ap['FileSystemId']!r}, not its own"

    gone = sorted(created)[0]
    efs.delete_access_point(AccessPointId=gone)
    remaining = created - {gone}
    _until(lambda: set(_unpaged(efs, fs_id)), lambda s: s == remaining,
           "the deleted access point dropped from the list", wait_s)
    ids, lengths = _paged(efs, fs_id, 1)
    assert all(n <= 1 for n in lengths), f"a page held more than MaxResults=1 after the delete: {lengths!r}"
    assert len(ids) == len(set(ids)), f"paging after the delete returned an id twice: {ids!r}"
    assert set(ids) == remaining, (
        f"paging after the delete holds {sorted(ids)!r}, expected the {len(remaining)} remaining access points"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
