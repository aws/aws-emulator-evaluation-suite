"""create-application-same-client-token-returns-first-application."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-application-same-client-token-returns-first-application"
GROUP = "application"
SERVICES = ["opensearch"]


def _settle(aos, app_id: str, budget_s: float) -> dict:
    """GetApplication once the application has left its transitional states."""
    deadline = time.monotonic() + budget_s
    last = aos.get_application(id=app_id)
    while last.get("status") not in ("ACTIVE", "FAILED") and time.monotonic() < deadline:
        time.sleep(2)
        last = aos.get_application(id=app_id)
    return last


def _delete_settled(aos, app_id: str) -> None:
    """DeleteApplication, after the operation in progress on the application has finished."""
    try:
        _settle(aos, app_id, 240.0)
        aos.delete_application(id=app_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _ids_named(aos, name: str) -> list:
    return [
        item["id"]
        for page in aos.get_paginator("list_applications").paginate()
        for item in page.get("ApplicationSummaries", [])
        if item.get("name") == name
    ]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A CreateApplication retried with the same clientToken and parameters returns the first
    call's application instead of a name conflict, and only one application exists.
    """
    aos = ctx.client("opensearch")
    name = ctx.unique_name("sim2real-ctk-")[:30].rstrip("-")
    token = str(uuid.uuid4())
    request = {
        "name": name,
        "clientToken": token,
        "tagList": [{"Key": "sim2real", "Value": CHECK}],
    }
    first = aos.create_application(**request)
    app_id = first["id"]
    ctx.on_cleanup(lambda a=app_id: _delete_settled(aos, a))
    assert re.fullmatch(r"[a-z0-9]{3,30}", app_id), f"application id has an unexpected shape: {app_id!r}"
    arn_shape = rf"arn:aws[a-z-]*:opensearch:{re.escape(ctx.region)}:{ctx.account}:application/{app_id}"
    assert re.fullmatch(arn_shape, first["arn"]), f"CreateApplication arn {first['arn']!r}"

    try:
        second = aos.create_application(**request)
    except ClientError as exc:
        raise AssertionError(
            f"the retried CreateApplication was refused: {exc.response['Error']!r}"
        ) from exc
    if second.get("id") != app_id:
        ctx.on_cleanup(lambda a=second.get("id"): _delete_settled(aos, a))
    same = {k: (first.get(k), second.get(k)) for k in ("id", "arn", "name")}
    assert all(a == b for a, b in same.values()), f"retried create differs (first, retry): {same!r}"

    # Control: the same name under a fresh token is a conflict, so the token made the retry succeed.
    try:
        stray = aos.create_application(**{**request, "clientToken": str(uuid.uuid4())})
    except ClientError as exc:
        refused = (exc.response["Error"]["Code"], exc.response["Error"].get("Message"))
    else:
        ctx.on_cleanup(lambda a=stray.get("id"): _delete_settled(aos, a))
        raise AssertionError(f"CreateApplication of a taken name with a fresh token succeeded: {stray!r}")
    expected = ("ConflictException", f"Application name {name} already exists")
    assert refused == expected, f"same name, fresh token: {refused!r}, expected {expected!r}"

    # The listing can trail the create; poll until the application appears.
    left = ctx.time_left()
    deadline = time.monotonic() + (min(120.0, left - 30) if left is not None else 120.0)
    ids = _ids_named(aos, name)
    while app_id not in ids and time.monotonic() < deadline:
        time.sleep(2)
        ids = _ids_named(aos, name)
    assert ids == [app_id], f"applications named {name!r} after the retry: {ids!r}"
    left = ctx.time_left()
    got = _settle(aos, app_id, min(300.0, left - 60) if left is not None else 300.0)
    assert got["status"] == "ACTIVE", f"application settled at {got['status']!r}, expected ACTIVE"
    assert got["name"] == name, f"GetApplication name {got['name']!r}, expected {name!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
