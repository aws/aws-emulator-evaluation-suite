"""list-sessions-single-item-pages-cover-each-session-once."""
from __future__ import annotations

import time
from collections import Counter

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-sessions-single-item-pages-cover-each-session-once"
GROUP = "pagination"
SERVICES = ["bedrock-agent-runtime"]

_OWN = 3
_SINGLE_PAGES = _OWN + 2
_FULL = 1000
_FULL_PAGE_CAP = 40


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """Walking ListSessions one item per page and then resuming from the last token with full pages,
    each nextToken leads on until a page carries none; no session repeats and each of the check's
    sessions appears once, whatever number of sessions the account holds.

    Reference: https://docs.aws.amazon.com/bedrock/latest/APIReference/API_agent-runtime_ListSessions.html
    """
    rt = ctx.client("bedrock-agent-runtime")

    own = []
    for i in range(_OWN):
        sid = rt.create_session(sessionMetadata={"ordinal": str(i)},
                                tags={"sim2real": CHECK})["sessionId"]
        ctx.on_cleanup(_session_teardown(rt, sid))
        own.append(sid)

    # A fresh session may reach the listing a moment after CreateSession answers, so the walk is
    # read again a few times until it holds every session of ours.
    for attempt in range(4):
        single, rest = _walk(rt)
        walked = [sid for page in single + rest for sid in page]
        seen = Counter(walked)
        if all(seen[sid] == 1 for sid in own):
            break
        time.sleep(1.0 + attempt)

    oversized = [p for p in single if len(p) > 1]
    assert not oversized, f"maxResults=1 pages held more than one session: {oversized!r}"
    oversized = [len(p) for p in rest if len(p) > _FULL]
    assert not oversized, f"maxResults={_FULL} pages held more sessions than that: {oversized!r}"
    repeated = sorted(sid for sid, n in seen.items() if n > 1)
    assert not repeated, f"{len(repeated)} session(s) appeared on more than one page of the walk"
    counts = {sid: seen[sid] for sid in own}
    assert all(n == 1 for n in counts.values()), (
        f"each of the check's sessions should appear exactly once across the walk; counts {counts!r}"
    )

    # A listing in full pages from the start names the same sessions of ours as the mixed walk.
    whole = _follow(rt, None, _FULL)
    flat = [sid for page in whole for sid in page]
    assert sorted(s for s in flat if s in own) == sorted(own), (
        f"a {_FULL}-item listing should hold each of {sorted(own)!r} once; it held "
        f"{sorted(s for s in flat if s in own)!r}"
    )


def _walk(rt) -> tuple[list[list[str]], list[list[str]]]:
    """Up to a few one-item pages, then the rest of the listing in full pages from the last token."""
    single = []
    token = None
    for _ in range(_SINGLE_PAGES):
        kwargs = {"maxResults": 1}
        if token:
            kwargs["nextToken"] = token
        resp = rt.list_sessions(**kwargs)
        single.append([s["sessionId"] for s in resp["sessionSummaries"]])
        token = resp.get("nextToken")
        if not token:
            return single, []
    return single, _follow(rt, token, _FULL)


def _follow(rt, token, page_size: int) -> list[list[str]]:
    """Every page of ListSessions from token on, as lists of session ids, until one has no nextToken."""
    pages = []
    for _ in range(_FULL_PAGE_CAP):
        kwargs = {"maxResults": page_size}
        if token:
            kwargs["nextToken"] = token
        resp = rt.list_sessions(**kwargs)
        pages.append([s["sessionId"] for s in resp["sessionSummaries"]])
        token = resp.get("nextToken")
        if not token:
            return pages
    raise AssertionError(
        f"ListSessions still returned a nextToken after {_FULL_PAGE_CAP} pages of {page_size}"
    )


def _session_teardown(rt, session_id):
    """End then delete the session; a session already gone is the only tolerated error."""

    def undo() -> None:
        try:
            rt.end_session(sessionIdentifier=session_id)
            rt.delete_session(sessionIdentifier=session_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return undo


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
