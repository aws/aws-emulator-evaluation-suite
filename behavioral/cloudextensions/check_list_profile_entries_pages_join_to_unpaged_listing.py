"""list-profile-entries-pages-join-to-unpaged-listing."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-profile-entries-pages-join-to-unpaged-listing"
GROUP = "pagination"
SERVICES = ["cloudextensions"]

_ID = re.compile(r"^[a-z0-9]{10,63}$")
_GONE = "ResourceNotFoundException"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _bindings() -> list:
    """One binding per published extension, each approving the capability it requires."""
    return [
        {"extensionIdentifier": "aws:parameterstore", "approve": ["parameterStoreRead"]},
        {"extensionIdentifier": "aws:appconfig", "approve": ["appconfigdata"]},
        {
            "extensionIdentifier": "aws:secretsmanager",
            "approve": ["secretsmanager"],
            "settings": {"security": {"ssrfToken": uuid.uuid4().hex}},
        },
    ]


def _unpaged(cx, pid: str) -> list:
    """Entry ids from one ListProfileEntries call whose page size holds every entry."""
    out = cx.list_profile_entries(profileIdentifier=pid, maxResults=100)
    assert "nextToken" not in out, "a 100-item page of three entries still returned a nextToken"
    return [e["id"] for e in out["items"]]


def _listed_all(cx, pid: str, want: set, ctx) -> list:
    """Poll the unpaged listing until it holds exactly the ``want`` ids, then return it."""
    left = ctx.time_left()
    deadline = time.monotonic() + (min(60.0, max(left - 20, 5.0)) if left is not None else 60.0)
    while True:
        ids = _unpaged(cx, pid)
        if set(ids) == want:
            return ids
        if time.monotonic() > deadline:
            raise AssertionError(f"the unpaged listing never held the 3 entries: {len(ids)}")
        time.sleep(1.0)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListProfileEntries paged one entry at a time yields every entry of the profile exactly once,
    the same set one unpaged call returns, and its last page carries no nextToken.
    """
    cx = ctx.client("cloudextensions")
    name = ctx.unique_name("sim2real-cx-")

    made = cx.create_profile(name=name, tags={"sim2real": CHECK})
    pid = made["id"]
    ctx.on_cleanup(_teardown(lambda p=pid: cx.delete_profile(identifier=p), _GONE))
    assert _ID.match(pid), f"profile id has shape {pid!r}"

    created = []
    for binding in _bindings():
        entry = cx.create_profile_entry(profileIdentifier=pid, tags={"sim2real": CHECK}, **binding)
        ctx.on_cleanup(
            _teardown(
                lambda e=entry["id"]: cx.delete_profile_entry(profileIdentifier=pid, identifier=e),
                _GONE,
            )
        )
        assert _ID.match(entry["id"]), f"entry id has shape {entry['id']!r}"
        assert entry["extensionId"] == binding["extensionIdentifier"], (
            f"entry binds {entry['extensionId']!r}, asked for {binding['extensionIdentifier']!r}"
        )
        created.append(entry["id"])
    assert len(set(created)) == 3, f"three creates returned {len(set(created))} distinct ids"

    unpaged = _listed_all(cx, pid, set(created), ctx)
    assert len(unpaged) == 3, f"the unpaged listing holds {len(unpaged)} items for 3 entries"

    joined, sizes, token = [], [], None
    for _ in range(10):
        kwargs = {"profileIdentifier": pid, "maxResults": 1}
        if token:
            kwargs["nextToken"] = token
        page = cx.list_profile_entries(**kwargs)
        sizes.append(len(page["items"]))
        joined.extend(e["id"] for e in page["items"])
        token = page.get("nextToken")
        if not token:
            break
    assert token is None, f"paging at one item still had a nextToken after {len(sizes)} pages"
    assert max(sizes) == 1, f"a maxResults=1 page held {max(sizes)} items; page sizes {sizes!r}"
    assert len(joined) == len(set(joined)), f"paging returned an entry twice; page sizes {sizes!r}"
    assert sorted(joined) == sorted(unpaged), (
        f"the pages joined to {len(joined)} ids, not the unpaged set of {len(unpaged)}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
