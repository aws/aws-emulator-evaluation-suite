"""describe-access-points-unissued-next-token-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-access-points-unissued-next-token-rejected"
GROUP = "pagination"
SERVICES = ["efs"]

_UNISSUED = "sim2real-token-never-issued"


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


def _refusal(fn) -> tuple[int, str, str]:
    """(HTTP status, Error.Code, Error.Message) of the refusal ``fn`` raises; a success raises."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return exc.response["ResponseMetadata"]["HTTPStatusCode"], err["Code"], err.get("Message")
    raise AssertionError(f"expected a refusal, but the call answered {sorted(result)!r}")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DescribeAccessPoints refuses a NextToken it never issued with 400 BadRequest, while the
    token it did issue returns the file system's other access point, before and after the refusal.
    """
    efs = ctx.client("efs")
    left = ctx.time_left()
    left = 600.0 if left is None else left
    wait_s = max(30.0, min(180.0, left / 4))

    token = ctx.unique_name("sim2real-efs-atok-")
    fs_id = efs.create_file_system(
        CreationToken=token, Tags=[{"Key": "sim2real", "Value": CHECK}, {"Key": "Name", "Value": token}]
    )["FileSystemId"]
    ctx.on_cleanup(_teardown(lambda: efs.delete_file_system(FileSystemId=fs_id), "FileSystemNotFound"))
    assert re.fullmatch(r"fs-[0-9a-f]{8,40}", fs_id), f"FileSystemId has an unexpected form: {fs_id!r}"
    deadline = time.monotonic() + wait_s
    while efs.describe_file_systems(FileSystemId=fs_id)["FileSystems"][0]["LifeCycleState"] != "available":
        if time.monotonic() > deadline:
            raise AssertionError(f"the file system was not available within {wait_s:.0f}s")
        time.sleep(2.0)

    created = set()
    for label in ("left", "right"):
        ap_id = efs.create_access_point(
            FileSystemId=fs_id,
            ClientToken=f"{token}-{label}"[-64:],
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        )["AccessPointId"]
        ctx.on_cleanup(_teardown(lambda a=ap_id: efs.delete_access_point(AccessPointId=a), "AccessPointNotFound"))
        assert re.fullmatch(r"fsap-[0-9a-f]{8,40}", ap_id), f"AccessPointId has an unexpected form: {ap_id!r}"
        created.add(ap_id)

    deadline = time.monotonic() + wait_s
    while True:
        first = efs.describe_access_points(FileSystemId=fs_id, MaxResults=1)
        issued = first.get("NextToken")
        if issued is not None:
            break
        if time.monotonic() > deadline:
            raise AssertionError("with two access points created, a MaxResults=1 page never carried NextToken")
        time.sleep(2.0)
    assert isinstance(issued, str) and 1 <= len(issued) <= 128, f"NextToken has length {len(issued)!r}"
    first_ids = {ap["AccessPointId"] for ap in first["AccessPoints"]}
    assert len(first_ids) == 1 and first_ids <= created, f"the first page holds {sorted(first_ids)!r}"

    control = efs.describe_access_points(FileSystemId=fs_id, MaxResults=1, NextToken=issued)
    control_ids = {ap["AccessPointId"] for ap in control["AccessPoints"]}
    assert control_ids == created - first_ids, (
        f"the issued token's page holds {sorted(control_ids)!r}, expected {sorted(created - first_ids)!r}"
    )

    status, code, message = _refusal(
        lambda: efs.describe_access_points(FileSystemId=fs_id, MaxResults=1, NextToken=_UNISSUED)
    )
    assert (status, code, message) == (400, "BadRequest", "The provided pagination token is invalid."), (
        f"an unissued NextToken was answered {(status, code, message)!r}"
    )

    again = efs.describe_access_points(FileSystemId=fs_id, MaxResults=1, NextToken=issued)
    again_ids = {ap["AccessPointId"] for ap in again["AccessPoints"]}
    assert again_ids == control_ids, (
        f"after the refusal the issued token's page holds {sorted(again_ids)!r}, before it {sorted(control_ids)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
