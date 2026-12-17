"""describe-file-systems-unissued-marker-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-file-systems-unissued-marker-rejected"
GROUP = "pagination"
SERVICES = ["efs"]

_UNISSUED = "sim2real-marker-never-issued"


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
    """DescribeFileSystems refuses a Marker it never issued with 400 BadRequest, while the
    NextMarker it did issue continues the listing, before and after the refusal.
    """
    efs = ctx.client("efs")
    stem = ctx.unique_name("sim2real-efs-fmark-")
    mine = set()
    for label in ("a", "b"):
        creation_token = f"{stem}-{label}"[-64:]
        fs_id = efs.create_file_system(
            CreationToken=creation_token,
            Tags=[{"Key": "sim2real", "Value": CHECK}, {"Key": "Name", "Value": creation_token}],
        )["FileSystemId"]
        ctx.on_cleanup(_teardown(lambda f=fs_id: efs.delete_file_system(FileSystemId=f), "FileSystemNotFound"))
        assert re.fullmatch(r"fs-[0-9a-f]{8,40}", fs_id), f"FileSystemId has an unexpected form: {fs_id!r}"
        mine.add(fs_id)

    deadline = time.monotonic() + 120.0
    while True:
        first = efs.describe_file_systems(MaxItems=1)
        issued = first.get("NextMarker")
        if issued is not None:
            break
        if time.monotonic() > deadline:
            raise AssertionError("with two file systems created, a MaxItems=1 page never carried NextMarker")
        time.sleep(2.0)
    assert isinstance(issued, str) and 1 <= len(issued) <= 128, f"NextMarker has length {len(issued)!r}"
    first_ids = [fs["FileSystemId"] for fs in first["FileSystems"]]

    control = efs.describe_file_systems(MaxItems=1, Marker=issued)
    assert control.get("Marker") == issued, f"the issued Marker was echoed as {control.get('Marker')!r}"
    control_ids = [fs["FileSystemId"] for fs in control["FileSystems"]]
    assert len(control_ids) == 1 and control_ids != first_ids, (
        f"the issued Marker's page holds {control_ids!r}, after a first page of {first_ids!r}"
    )

    status, code, message = _refusal(lambda: efs.describe_file_systems(MaxItems=1, Marker=_UNISSUED))
    assert (status, code, message) == (400, "BadRequest", "The provided pagination token is invalid."), (
        f"an unissued Marker was answered {(status, code, message)!r}"
    )

    again = efs.describe_file_systems(MaxItems=1, Marker=issued)
    again_ids = [fs["FileSystemId"] for fs in again["FileSystems"]]
    assert again_ids == control_ids, (
        f"after the refusal the issued Marker's page holds {again_ids!r}, before it {control_ids!r}"
    )
    assert again.get("Marker") == issued, f"after the refusal the issued Marker was echoed as {again.get('Marker')!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
