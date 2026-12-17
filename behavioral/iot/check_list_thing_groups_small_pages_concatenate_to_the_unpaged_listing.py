"""list-thing-groups-small-pages-concatenate-to-the-unpaged-listing."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-thing-groups-small-pages-concatenate-to-the-unpaged-listing"
GROUP = "pagination"
SERVICES = ["iot"]

_GROUPS = 5
_PAGE = 2


def _remove_group(iot, name):
    try:
        iot.delete_thing_group(thingGroupName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _walk(iot, prefix, page_size):
    """Every page ListThingGroups returns for ``prefix``, following nextToken by hand."""
    pages, token = [], None
    for _ in range(50):
        kwargs = {"namePrefixFilter": prefix, "maxResults": page_size}
        if token:
            kwargs["nextToken"] = token
        resp = iot.list_thing_groups(**kwargs)
        pages.append([g["groupName"] for g in resp["thingGroups"]])
        token = resp.get("nextToken")
        if not token:
            return pages
    raise AssertionError(f"ListThingGroups for {prefix!r} kept issuing tokens past 50 pages")


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListThingGroups paged two at a time yields pages of at most two whose concatenation holds
    each of the caller's groups exactly once, the same set the unpaged listing returns."""
    iot = ctx.client("iot")
    prefix = ctx.unique_name("sim2real-tgpage-")
    names = [f"{prefix}-{i}" for i in range(_GROUPS)]
    for name in names:
        iot.create_thing_group(thingGroupName=name, tags=[{"Key": "sim2real", "Value": CHECK}])
        ctx.on_cleanup(lambda n=name: _remove_group(iot, n))

    deadline = time.monotonic() + 60
    while True:
        unpaged = [n for page in _walk(iot, prefix, 250) for n in page]
        if set(names) <= set(unpaged):
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"the unpaged listing never held all {_GROUPS} groups; it held {unpaged!r}")
        time.sleep(2)
    assert sorted(unpaged) == sorted(names), f"unpaged listing for the prefix was {unpaged!r}, expected {names!r}"

    pages = _walk(iot, prefix, _PAGE)
    oversized = [p for p in pages if len(p) > _PAGE]
    assert not oversized, f"pages larger than maxResults={_PAGE}: {oversized!r}"
    assert len(pages) >= 3, f"{_GROUPS} groups at {_PAGE} per page came back in {len(pages)} page(s): {pages!r}"
    joined = [n for page in pages for n in page]
    repeats = sorted({n for n in joined if joined.count(n) > 1})
    assert not repeats, f"groups listed on more than one page: {repeats!r}"
    assert sorted(joined) == sorted(unpaged), (
        f"the concatenated pages {joined!r} differ from the unpaged listing {unpaged!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
