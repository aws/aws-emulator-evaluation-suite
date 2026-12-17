"""create-runtime-fields-read-back-by-name-and-arn."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-runtime-fields-read-back-by-name-and-arn"
GROUP = "runtimes"
SERVICES = ["lambda-core"]

_ISO_INSTANT = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:?\d{2})$")


def _millis(stamp: str) -> tuple[str, int]:
    """An ISO 8601 UTC instant as (whole seconds, milliseconds), whatever its fraction digits."""
    m = _ISO_INSTANT.match(stamp or "")
    assert m and m.group(2) == "Z", f"{stamp!r} is not an ISO 8601 UTC instant"
    fraction = (m.group(1) or ".0")[1:]
    return stamp[:19], int((fraction + "000")[:3])


def _schedule_runtime_deletion(core, name: str) -> None:
    """Schedule deletion of runtime ``name`` unless it is already gone or scheduled."""
    try:
        state = core.get_runtime(RuntimeName=name).get("State")
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    if state in ("PENDING_DELETION", "DELETING"):
        return
    try:
        core.delete_runtime(RuntimeName=name, RecoveryWindowInDays=7)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _await_state(ctx, core, ident: str, want: str) -> dict:
    """GetRuntime for ``ident`` once its State is ``want``, polled within the time left."""
    left = ctx.time_left()
    deadline = time.monotonic() + max(30.0, min(120.0, (left or 120.0) - 30.0))
    while True:
        got = core.get_runtime(RuntimeName=ident)
        if got.get("State") == want:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"runtime State stayed {got.get('State')!r}, never {want!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CreateRuntime returns the runtime's ARN, name and settings, and GetRuntime by name and by
    that ARN reads back the same ACTIVE runtime with the description, license and timestamps.
    """
    core = ctx.client("lambda-core")
    account = ctx.client("sts").get_caller_identity()["Account"]
    name = ctx.unique_name("sim2real-behav-rt-")
    description = f"runtime {name} with a check-written description"
    license_info = "MIT-0"

    created = core.create_runtime(
        Name=name, Description=description, LicenseInfo=license_info,
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(lambda: _schedule_runtime_deletion(core, name))

    arn = created["Arn"]
    want_arn = re.compile(
        rf"^arn:aws[a-z-]*:lambda:{re.escape(ctx.region)}:{account}:runtime/{re.escape(name)}$"
    )
    assert want_arn.match(arn), f"CreateRuntime Arn {arn!r} is not the runtime ARN for {name!r}"
    assert created["Name"] == name, f"CreateRuntime Name was {created.get('Name')!r}"
    assert created.get("Description") == description, (
        f"CreateRuntime Description was {created.get('Description')!r}"
    )
    assert created.get("LicenseInfo") == license_info, (
        f"CreateRuntime LicenseInfo was {created.get('LicenseInfo')!r}"
    )
    for field in ("Created", "LastModified"):
        assert _ISO_INSTANT.match(created.get(field) or ""), (
            f"CreateRuntime {field} was {created.get(field)!r}, not an ISO 8601 instant"
        )

    by_name = _await_state(ctx, core, name, "ACTIVE")
    by_arn = core.get_runtime(RuntimeName=arn)
    for label, got in (("name", by_name), ("ARN", by_arn)):
        seen = {k: got.get(k) for k in ("Arn", "Name", "Description", "LicenseInfo")}
        want = {"Arn": arn, "Name": name, "Description": description,
                "LicenseInfo": license_info}
        assert seen == want, f"GetRuntime by {label} returned {seen!r}, expected {want!r}"
        # The create answer may carry a finer fraction than a read; the instant is the same.
        assert _millis(got.get("Created")) == _millis(created["Created"]), (
            f"GetRuntime by {label} Created {got.get('Created')!r} is not the instant "
            f"CreateRuntime returned, {created['Created']!r}"
        )
        assert _millis(got.get("LastModified")) >= _millis(got["Created"]), (
            f"GetRuntime by {label} LastModified {got.get('LastModified')!r} precedes "
            f"Created {got['Created']!r}"
        )
        assert got.get("State") == "ACTIVE", f"GetRuntime by {label} State {got.get('State')!r}"
        assert "PendingDeletionAt" not in got, (
            f"an ACTIVE runtime read by {label} carried PendingDeletionAt "
            f"{got.get('PendingDeletionAt')!r}"
        )
    # Nothing changes the runtime between the two reads, so both carry one LastModified instant.
    assert _millis(by_arn["LastModified"]) == _millis(by_name["LastModified"]), (
        f"GetRuntime by ARN LastModified {by_arn['LastModified']!r} differs from the read by "
        f"name, {by_name['LastModified']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
