"""list-browser-profiles-single-item-pages-match-full-listing."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-browser-profiles-single-item-pages-match-full-listing"
GROUP = "pagination"
SERVICES = ["bedrock-agentcore-control"]

_PROFILE_COUNT = 3


def _profile_name(ctx) -> str:
    """A browser profile name: letters, digits and underscores only."""
    return ctx.unique_name("sim2real_bpp_").replace("-", "_")


def _drop_profile(bac, profile_id: str) -> None:
    """Delete one profile and read it until it is gone or reports DELETED."""
    try:
        bac.delete_browser_profile(profileId=profile_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
        return
    deadline = time.monotonic() + 120
    while True:
        try:
            status = bac.get_browser_profile(profileId=profile_id)["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if status == "DELETED":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"browser profile still {status!r} 120 s after its delete")
        time.sleep(2)


def _walk(bac, **kwargs) -> list[list[str]]:
    """Every page of ListBrowserProfiles, as the list of profile ids on each page."""
    pages: list[list[str]] = []
    token = None
    while True:
        args = dict(kwargs)
        if token:
            args["nextToken"] = token
        resp = bac.list_browser_profiles(**args)
        pages.append([p["profileId"] for p in resp["profileSummaries"]])
        token = resp.get("nextToken")
        if not token:
            return pages
        if len(pages) > 500:
            raise AssertionError("ListBrowserProfiles kept returning a nextToken past 500 pages")


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListBrowserProfiles paged one item at a time yields every profile the full listing holds,
    each exactly once, so a client walking small pages neither skips nor repeats a profile.
    """
    bac = ctx.client("bedrock-agentcore-control")

    own: set[str] = set()
    for i in range(_PROFILE_COUNT):
        made = bac.create_browser_profile(
            name=_profile_name(ctx),
            description=f"sim2real paging member {i}",
            tags={"sim2real": CHECK},
        )
        profile_id = made["profileId"]
        ctx.on_cleanup(lambda pid=profile_id: _drop_profile(bac, pid))
        own.add(profile_id)

    # A new profile can take a moment to appear in the listing; wait until all of ours do.
    deadline = time.monotonic() + 90
    while True:
        full_pages = _walk(bac)
        full = [pid for page in full_pages for pid in page]
        if own <= set(full):
            break
        if time.monotonic() > deadline:
            raise AssertionError(
                f"the full listing still lacks {len(own - set(full))} of {len(own)} new profiles"
            )
        time.sleep(2)

    small_pages = _walk(bac, maxResults=1)
    oversized = [page for page in small_pages if len(page) > 1]
    assert oversized == [], f"maxResults=1 returned pages holding {[len(p) for p in oversized]!r} items"

    small = [pid for page in small_pages for pid in page]
    repeated = sorted({pid for pid in small if small.count(pid) > 1} & own)
    assert repeated == [], f"{len(repeated)} of the check's profiles appeared on more than one page"

    own_small = [pid for pid in small if pid in own]
    own_full = [pid for pid in full if pid in own]
    assert sorted(own_small) == sorted(own_full), (
        f"single-item pages held {len(own_small)} of the check's profiles, "
        f"the full listing {len(own_full)}; missing from pages: {len(set(own_full) - set(own_small))}"
    )
    assert set(own_small) == own, (
        f"single-item pages held {len(set(own_small))} of the {len(own)} profiles the check created"
    )
    own_pages = [page for page in small_pages if set(page) & own]
    assert len(own_pages) == len(own), (
        f"the check's {len(own)} profiles spread over {len(own_pages)} single-item pages"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
