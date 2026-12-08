"""list-applications-pages-concatenate-to-unpaged-list."""
from __future__ import annotations

import time
from collections import Counter

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-applications-pages-concatenate-to-unpaged-list"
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


def _paged_ids(aos, page_size: int | None) -> tuple[list[str], int]:
    """Every id across ListApplications pages, and the largest page; None omits maxResults."""
    ids: list[str] = []
    largest = 0
    token = None
    for _ in range(60):
        kwargs = {} if page_size is None else {"maxResults": page_size}
        if token:
            kwargs["nextToken"] = token
        page = aos.list_applications(**kwargs)
        rows = page.get("ApplicationSummaries", [])
        largest = max(largest, len(rows))
        ids.extend(r["id"] for r in rows)
        token = page.get("nextToken")
        if not token:
            return ids, largest
    raise AssertionError("ListApplications kept returning a nextToken after 60 pages")


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListApplications paged one at a time lists the check's own applications in the same order
    as a listing without maxResults, each exactly once in both, and no page larger than maxResults.
    """
    aos = ctx.client("opensearch")
    own: list[str] = []
    for _ in range(3):
        name = ctx.unique_name("sim2real-lap-")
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

    deadline = time.monotonic() + _wait_s(ctx, 240.0)
    pause = 2.0
    while True:
        statuses = {a: aos.get_application(id=a)["status"] for a in own}
        if all(s in {"ACTIVE", "FAILED"} for s in statuses.values()):
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"applications never settled: {statuses!r}")
        # GetApplication is rate limited: back off from 2 s up to 15 s.
        time.sleep(pause)
        pause = min(pause * 2, 15.0)
    assert set(statuses.values()) == {"ACTIVE"}, f"applications settled as {statuses!r}"

    unpaged, _ = _paged_ids(aos, None)
    unpaged_own = [a for a in unpaged if a in own]
    assert Counter(unpaged_own) == Counter(own), (
        f"a listing without maxResults holds the check's applications {unpaged_own!r}, "
        "expected each once"
    )

    paged, largest = _paged_ids(aos, 1)
    assert largest == 1, f"a maxResults=1 page carried {largest} applications"
    paged_own = [a for a in paged if a in own]
    assert Counter(paged_own) == Counter(own), (
        f"pages of one hold the check's applications {paged_own!r}, expected each once"
    )
    assert paged_own == unpaged_own, (
        f"pages of one list the check's applications as {paged_own!r}, "
        f"a listing without maxResults as {unpaged_own!r}"
    )

    # Deleting here, inside the check's own budget, keeps the slow delete out of cleanup.
    for app_id in own:
        assert _settled(ctx, aos, app_id) == "ACTIVE", f"application {app_id!r} did not settle ACTIVE"
        aos.delete_application(id=app_id)
    for app_id in own:
        _await_gone(ctx, aos, app_id)
    after, _ = _paged_ids(aos, 1)
    stale = [a for a in after if a in own]
    assert stale == [], f"deleted applications still listed on pages of one: {stale!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
