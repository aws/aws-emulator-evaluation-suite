"""list-connection-functions-pages-one-item-per-marker."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-connection-functions-pages-one-item-per-marker"
GROUP = "pagination"
SERVICES = ["cloudfront"]

_HANDLER = b"function connectionHandler(connection) {\n    connection.allow();\n}\n"
_MAX_PAGES = 40
_WALKS = 6


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _delete_function(cf, fn_id: str) -> None:
    etag = cf.describe_connection_function(Identifier=fn_id)["ETag"]
    cf.delete_connection_function(Id=fn_id, IfMatch=etag)


def _walk(cf) -> list[list[str]]:
    """Every page of ListConnectionFunctions at MaxItems=1, following NextMarker to the end."""
    pages: list[list[str]] = []
    marker = None
    for _ in range(_MAX_PAGES):
        kwargs = {"MaxItems": 1, "Stage": "DEVELOPMENT"}
        if marker is not None:
            kwargs["Marker"] = marker
        resp = cf.list_connection_functions(**kwargs)
        ids = [s["Id"] for s in resp.get("ConnectionFunctions", [])]
        nxt = resp.get("NextMarker")
        assert len(ids) <= 1, f"MaxItems=1 page returned {len(ids)} items"
        if nxt:
            assert len(ids) == 1, f"a page carrying NextMarker must be full at MaxItems=1, got {len(ids)} items"
        pages.append(ids)
        if not nxt:
            return pages
        marker = nxt
    raise AssertionError(f"ListConnectionFunctions still returned NextMarker after {_MAX_PAGES} pages")


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListConnectionFunctions at MaxItems=1 returns full pages with a NextMarker that, passed back as
    Marker, yields the following page; the walk reaches both own functions once each and ends tokenless.

    Reference: https://docs.aws.amazon.com/cloudfront/latest/APIReference/API_ListConnectionFunctions.html
    """
    cf = ctx.client("cloudfront")
    own = []
    for label in ("first", "second"):
        created = cf.create_connection_function(
            Name=ctx.unique_name(f"sim2real-behav-pagefn-{label}-"),
            ConnectionFunctionConfig={"Comment": f"paging subject {label}", "Runtime": "cloudfront-js-2.0"},
            ConnectionFunctionCode=_HANDLER,
            Tags={"Items": [{"Key": "sim2real", "Value": CHECK}]},
        )
        fn_id = created["ConnectionFunctionSummary"]["Id"]
        ctx.on_cleanup(_teardown(lambda i=fn_id: _delete_function(cf, i), "EntityNotFound"))
        assert fn_id.startswith("cf_") and len(fn_id) > 3, f"connection function id has an unexpected shape: {fn_id!r}"
        own.append(fn_id)

    deadline = time.monotonic() + max(30.0, min(120.0, ctx.time_left() - 60.0))
    for _ in range(_WALKS):
        pages = _walk(cf)
        flat = [i for page in pages for i in page]
        if all(i in flat for i in own) or time.monotonic() > deadline:
            break
        time.sleep(2)

    assert len(pages) >= 2, f"two own functions at MaxItems=1 must span at least 2 pages, got {len(pages)}"
    assert len(pages[0]) == 1, f"the first page must be full at MaxItems=1, got {len(pages[0])} items"
    duplicates = sorted({i for i in flat if flat.count(i) > 1})
    assert not duplicates, f"{len(duplicates)} function id(s) appeared on more than one page"
    missing = [i for i in own if i not in flat]
    assert not missing, f"{len(missing)} of the 2 own functions never appeared across {len(pages)} pages"
    own_pages = [n for n, page in enumerate(pages) if any(i in own for i in page)]
    assert len(own_pages) == 2, f"the 2 own functions must sit on 2 distinct pages, got page indexes {own_pages!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
