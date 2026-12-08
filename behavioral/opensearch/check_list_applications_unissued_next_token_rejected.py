"""list-applications-unissued-next-token-rejected."""
from __future__ import annotations

import base64
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-applications-unissued-next-token-rejected"
GROUP = "applications"
SERVICES = ["opensearch"]


def _wait_s(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    if left is None:
        return cap_s
    return max(5.0, min(cap_s, left - 30.0))


def _gone(aos, app_id: str) -> bool:
    try:
        aos.get_application(id=app_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return True
        raise
    return False


def _await_gone(ctx, aos, app_id: str) -> None:
    deadline = time.monotonic() + _wait_s(ctx, 600.0)
    pause = 2.0
    while True:
        if _gone(aos, app_id):
            return
        if time.monotonic() > deadline:
            raise AssertionError("application still readable after its delete")
        # GetApplication is rate limited: back off from 2 s up to 15 s.
        time.sleep(pause)
        pause = min(pause * 2, 15.0)


def _settled(ctx, aos, app_id: str) -> str | None:
    """Poll GetApplication until no create or update is in progress; None once not found."""
    deadline = time.monotonic() + _wait_s(ctx, 600.0)
    pause = 2.0
    while True:
        try:
            status = aos.get_application(id=app_id)["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return None
            raise
        if status not in {"CREATING", "UPDATING"}:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"application still {status} when it was to be deleted")
        # GetApplication is rate limited: back off from 2 s up to 15 s.
        time.sleep(pause)
        pause = min(pause * 2, 15.0)


def _remove_app(ctx, aos, app_id: str) -> None:
    """Delete the application once it is settled, unless a delete is under way; await not-found."""
    status = _settled(ctx, aos, app_id)
    if status is None:
        return
    if status != "DELETING":
        try:
            aos.delete_application(id=app_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
    _await_gone(ctx, aos, app_id)


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; an unexpected success raises with the result."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListApplications refuses a nextToken it never issued, while the token it returned for a
    page of one is accepted and continues the listing.
    """
    aos = ctx.client("opensearch")
    own: list[str] = []
    for _ in range(2):
        name = ctx.unique_name("sim2real-lat-")
        made = aos.create_application(
            name=name, tagList=[{"Key": "sim2real", "Value": CHECK}]
        )
        app_id = made["id"]
        ctx.on_cleanup(lambda a=app_id: _remove_app(ctx, aos, a))
        assert made["name"] == name, f"CreateApplication echoed name {made['name']!r}"
        assert app_id.isalnum() and app_id.islower() and 3 <= len(app_id) <= 30, (
            f"CreateApplication returned id {app_id!r}, outside ^[a-z0-9]{{3,30}}$"
        )
        own.append(app_id)

    first = aos.list_applications(maxResults=1)
    issued = first.get("nextToken")
    assert issued, f"a page of one over at least two applications carried no nextToken: {first!r}"
    second = aos.list_applications(maxResults=1, nextToken=issued)
    assert len(second.get("ApplicationSummaries", [])) == 1, (
        f"the issued token's page carried {second.get('ApplicationSummaries')!r}"
    )
    assert second["ApplicationSummaries"][0]["id"] != first["ApplicationSummaries"][0]["id"], (
        "the issued token returned the first page's application again"
    )

    forged = "c2ltMnJlYWwtbmV2ZXItaXNzdWVk"
    got = _refusal(lambda: aos.list_applications(maxResults=1, nextToken=forged))
    # The service reads the token's first two decoded bytes as a schema number.
    schema = int.from_bytes(base64.b64decode(forged)[:2], "big")
    expected = (
        "ValidationException",
        f"Pagination token exception in operation 'ListWebApps': invalid payload wrapping schema "
        f"{schema}",
    )
    assert got == expected, f"an unissued nextToken gave {got!r}, expected {expected!r}"

    again = aos.list_applications(maxResults=1, nextToken=issued)
    assert again["ApplicationSummaries"][0]["id"] == second["ApplicationSummaries"][0]["id"], (
        "after the refusal the issued token no longer returned its page"
    )

    for app_id in own:
        assert _settled(ctx, aos, app_id) == "ACTIVE", f"application {app_id!r} did not settle ACTIVE"
        aos.delete_application(id=app_id)
    for app_id in own:
        _await_gone(ctx, aos, app_id)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
