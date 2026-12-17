"""list-browsers-single-item-pages-concatenate-to-full-listing."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-browsers-single-item-pages-concatenate-to-full-listing"
GROUP = "pagination"
SERVICES = ["bedrock-agentcore-control"]

_OWN_BROWSERS = 3


def _browser_name(ctx, n: int) -> str:
    """A custom browser name: a letter first, then letters, digits and underscores, at most 48."""
    raw = ctx.unique_name(f"sim2realpg{n}")
    return "".join(ch if ch.isalnum() else "_" for ch in raw)[:48]


def _walk(bac, page_size: int, max_pages: int) -> list[list[str]]:
    """The browser ids of every CUSTOM page, in page order, at ``page_size`` per request.

    A nextToken handed out twice, or more than ``max_pages`` pages, means the paging never ends.
    """
    pages: list[list[str]] = []
    seen_tokens: set[str] = set()
    kwargs: dict = {"maxResults": page_size, "type": "CUSTOM"}
    while True:
        page = bac.list_browsers(**kwargs)
        pages.append([b["browserId"] for b in page["browserSummaries"]])
        token = page.get("nextToken")
        if not token:
            return pages
        if token in seen_tokens:
            raise AssertionError(f"paging at {page_size} returned a nextToken it already issued")
        if len(pages) >= max_pages:
            raise AssertionError(f"paging at {page_size} did not end after {len(pages)} pages")
        seen_tokens.add(token)
        kwargs["nextToken"] = token


def _await_ready(bac, browser_id: str, *, budget_s: float = 180.0) -> dict:
    """Poll GetBrowser until the browser leaves CREATING; raise when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        got = bac.get_browser(browserId=browser_id)
        if got["status"] != "CREATING":
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"browser still CREATING after {budget_s}s")
        time.sleep(2)


def _delete_browser(bac, browser_id: str, *, budget_s: float = 120.0) -> None:
    """Delete the browser once it is out of CREATING, then wait until a read finds it gone."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            status = bac.get_browser(browserId=browser_id)["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if status == "DELETED":
            return
        if status not in ("CREATING", "DELETING"):
            try:
                bac.delete_browser(browserId=browser_id)
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                    return
                raise
        if time.monotonic() > deadline:
            raise AssertionError(f"browser still {status!r} after {budget_s}s of teardown")
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListBrowsers paged one or two items at a time yields each of the caller's own custom
    browsers exactly once, never issuing a nextToken twice, in pages no larger than maxResults.
    """
    bac = ctx.client("bedrock-agentcore-control")
    own: list[str] = []
    for n in range(_OWN_BROWSERS):
        name = _browser_name(ctx, n)
        made = bac.create_browser(
            name=name,
            networkConfiguration={"networkMode": "PUBLIC"},
            tags={"sim2real": CHECK},
        )
        own.append(made["browserId"])
        ctx.on_cleanup(lambda bid=made["browserId"]: _delete_browser(bac, bid))
        assert re.fullmatch(re.escape(name) + r"-[a-zA-Z0-9]{10}", made["browserId"]), (
            f"the browserId is not the name, a hyphen and ten alphanumerics: "
            f"{len(made['browserId'])} chars"
        )
    for browser_id in own:
        state = _await_ready(bac, browser_id)
        assert state["status"] == "READY", f"a created browser settled on {state['status']!r}"

    deadline = time.monotonic() + 60
    while True:
        unpaged = [bid for page in _walk(bac, 100, 1000) for bid in page]
        if set(own) <= set(unpaged):
            break
        if time.monotonic() > deadline:
            missing = len(set(own) - set(unpaged))
            raise AssertionError(f"{missing} of the check's browsers never appeared in ListBrowsers")
        time.sleep(2)

    single = _walk(bac, 1, len(unpaged) + 3)
    oversized = [len(p) for p in single if len(p) > 1]
    assert not oversized, f"maxResults=1 returned pages of sizes {oversized!r}"
    flat = [bid for page in single for bid in page]
    own_hits = {bid: flat.count(bid) for bid in own}
    assert all(c == 1 for c in own_hits.values()), (
        f"each own browser should appear once across single-item pages, counts were "
        f"{sorted(own_hits.values())!r}"
    )
    assert len(single) >= _OWN_BROWSERS, (
        f"{_OWN_BROWSERS} browsers at one per page took only {len(single)} page(s)"
    )

    two = _walk(bac, 2, len(unpaged) // 2 + 3)
    flat_two = [bid for page in two for bid in page]
    assert all(len(p) <= 2 for p in two), f"maxResults=2 page sizes were {[len(p) for p in two]!r}"
    assert sorted(flat_two.count(bid) for bid in own) == [1] * _OWN_BROWSERS, (
        "paging two at a time did not yield each own browser exactly once"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
