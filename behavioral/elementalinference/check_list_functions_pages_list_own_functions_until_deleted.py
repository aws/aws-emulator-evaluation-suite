"""list-functions-pages-list-own-functions-until-deleted."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-functions-pages-list-own-functions-until-deleted"
GROUP = "function-listing"
SERVICES = ["elementalinference"]

_TAGS = {"sim2real": "list-functions-pages-list-own-functions-until-deleted"}
_MAX_PAGES = 60


def _all_pages(ei):
    """Every function summary, read one per page by following nextToken to the end."""
    seen, token = [], None
    for _ in range(_MAX_PAGES):
        kwargs = {"maxResults": 1}
        if token:
            kwargs["nextToken"] = token
        page = ei.list_functions(**kwargs)
        assert len(page["functions"]) <= 1, (
            f"maxResults=1 returned {len(page['functions'])} functions on one page"
        )
        seen.extend(page["functions"])
        token = page.get("nextToken")
        if not token:
            return seen
    raise AssertionError(f"the listing had more than {_MAX_PAGES} pages of one function each")


def _wait_for(read, done, what, ctx, floor_s=120.0):
    """Re-read until ``done(value)`` holds, within the runner's time left; raises naming the last value."""
    left = ctx.time_left()
    budget = floor_s if left is None else max(30.0, min(floor_s, left - 60.0))
    deadline = time.monotonic() + budget
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not hold within {budget:.0f}s; last read {value!r}")
        time.sleep(2.0)


def _drop(fn):
    """A cleanup that runs ``fn`` and treats only a not-found answer as already gone."""

    def run_it() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return run_it


def _mine(summaries, ids):
    """The summaries among ``summaries`` whose id is one of ``ids``, keyed by id, each counted once."""
    out = {}
    for s in summaries:
        if s["id"] in ids:
            assert s["id"] not in out, f"a function appeared on two pages: {s['name']!r}"
            out[s["id"]] = s
    return out


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Paging ListFunctions one at a time lists each new function once, with the media context derived
    from its request expression, and stops listing a function once it is deleted.
    """
    ei = ctx.client("elementalinference")

    wanted = {
        "transcript": ('{"words": media.transcript}', ["SUBTITLES"]),
        "clip": ('{"clipCount": $count(media.clip.clips)}', ["CLIP_METADATA"]),
    }
    made = {}
    for label, (expression, _context) in wanted.items():
        name = ctx.unique_name(f"sim2real-behav-eifn-{label}-")
        fid = ei.create_function(
            name=name, target={"passthrough": {}}, requestExpression=expression,
            description=f"reads the {label} context", tags=_TAGS,
        )["id"]
        ctx.on_cleanup(_drop(lambda f=fid: ei.delete_function(id=f)))
        made[label] = (fid, name)
    ids = {fid for fid, _ in made.values()}

    listed = _wait_for(
        lambda: _mine(_all_pages(ei), ids),
        lambda m: set(m) == ids and all(s["status"] == "AVAILABLE" for s in m.values()),
        "both new functions to list as AVAILABLE", ctx,
    )
    for label, (fid, name) in made.items():
        summary = listed[fid]
        expected = (name, f"reads the {label} context", wanted[label][1], {"passthrough": {}})
        got = (summary["name"], summary.get("description"), summary.get("contextTypes"),
               summary.get("target"))
        assert got == expected, f"the {label} function listed as {got!r}, expected {expected!r}"

    gone_id, _ = made["transcript"]
    kept_id, _ = made["clip"]
    ei.delete_function(id=gone_id)

    after = _wait_for(lambda: _mine(_all_pages(ei), ids), lambda m: gone_id not in m,
                      "the deleted function to leave the listing", ctx)
    assert set(after) == {kept_id}, (
        f"after one delete the listing holds {len(after)} of the check's functions, expected only the kept one"
    )
    assert after[kept_id]["status"] == "AVAILABLE", (
        f"the kept function listed as {after[kept_id]['status']!r}"
    )
    try:
        ghost = ei.get_function(id=gone_id)
    except ClientError as exc:
        err = (exc.response["Error"]["Code"], exc.response["Error"].get("Message"))
        assert err == ("ResourceNotFoundException", "Resource not found"), (
            f"reading the deleted function was refused with {err!r}"
        )
    else:
        raise AssertionError(f"the deleted function still reads back as {ghost['status']!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
