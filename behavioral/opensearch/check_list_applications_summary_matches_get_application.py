"""list-applications-summary-matches-get-application."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-applications-summary-matches-get-application"
GROUP = "application"
SERVICES = ["opensearch"]

_SHARED = ("arn", "createdAt", "endpoint", "id", "lastUpdatedAt", "name", "status")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _settled(aos, app_id: str, ctx) -> dict:
    """GetApplication once the application has left its transitional states."""
    left = ctx.time_left()
    deadline = time.monotonic() + (min(300.0, left - 60) if left is not None else 300.0)
    last = None
    while time.monotonic() < deadline:
        last = aos.get_application(id=app_id)
        if last.get("status") in ("ACTIVE", "FAILED"):
            return last
        time.sleep(2)
    raise AssertionError(f"application never settled; last status {last and last.get('status')!r}")


def _delete_when_settled(aos, app_id: str) -> None:
    """DeleteApplication once GetApplication reports ACTIVE or FAILED: a CREATING one is refused."""
    deadline = time.monotonic() + 300.0
    pause = 2.0
    while aos.get_application(id=app_id).get("status") not in ("ACTIVE", "FAILED"):
        if time.monotonic() >= deadline:
            raise AssertionError("application never settled, so it was not deleted")
        time.sleep(pause)
        pause = min(pause * 2, 20.0)
    aos.delete_application(id=app_id)


def _summary(aos, app_id: str):
    for page in aos.get_paginator("list_applications").paginate():
        for item in page.get("ApplicationSummaries", []):
            if item.get("id") == app_id:
                return item
    return None


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """The ListApplications entry for an application agrees with GetApplication on its arn,
    timestamps, endpoint, id, name and status once the application is ACTIVE.
    """
    aos = ctx.client("opensearch")
    name = ctx.unique_name("sim2real-lsa-")[:30].rstrip("-")
    created = aos.create_application(
        name=name, tagList=[{"Key": "sim2real", "Value": CHECK}]
    )
    app_id = created["id"]
    ctx.on_cleanup(_teardown(lambda a=app_id: _delete_when_settled(aos, a), "ResourceNotFoundException"))
    assert re.fullmatch(r"[a-z0-9]{3,30}", app_id), f"application id has an unexpected shape: {app_id!r}"
    arn_shape = rf"arn:aws[a-z-]*:opensearch:{re.escape(ctx.region)}:{ctx.account}:application/{app_id}"
    assert re.fullmatch(arn_shape, created["arn"]), f"CreateApplication arn {created['arn']!r}"

    got = _settled(aos, app_id, ctx)
    assert got["status"] == "ACTIVE", f"application settled at {got['status']!r}, expected ACTIVE"
    missing = [k for k in _SHARED if got.get(k) is None]
    assert not missing, f"GetApplication omits {missing!r}: {sorted(got)!r}"
    assert got["name"] == name, f"GetApplication name {got['name']!r}, expected {name!r}"
    assert got["arn"] == created["arn"], f"GetApplication arn {got['arn']!r} differs from create"

    # A list read can trail the write; poll until the entry reports the settled status.
    left = ctx.time_left()
    deadline = time.monotonic() + (min(120.0, left - 30) if left is not None else 120.0)
    item = _summary(aos, app_id)
    while (item is None or item.get("status") != got["status"]) and time.monotonic() < deadline:
        time.sleep(2)
        item = _summary(aos, app_id)
    assert item is not None, f"ListApplications never listed the application named {name!r}"

    again = aos.get_application(id=app_id)
    diffs = {
        k: (item.get(k), again.get(k)) for k in _SHARED if item.get(k) != again.get(k)
    }
    assert not diffs, f"ListApplications and GetApplication disagree (list, get): {diffs!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
