"""list-glossaries-single-item-pages-match-the-unpaged-listing."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-glossaries-single-item-pages-match-the-unpaged-listing"
GROUP = "pagination"
SERVICES = ["glue"]

_PAGE_CAP = 40
GLOSSARY_ID = re.compile(r"[a-z0-9]{1,36}")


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


def _walk(glue, page_size: int) -> tuple[list[str], list[int]]:
    """Every glossary Id in listing order and each page's item count."""
    ids: list[str] = []
    sizes: list[int] = []
    request = {"MaxResults": page_size}
    for _ in range(_PAGE_CAP):
        page = glue.list_glossaries(**request)
        items = page.get("Items", [])
        sizes.append(len(items))
        ids.extend(item["Id"] for item in items)
        token = page.get("NextToken")
        if not token:
            return ids, sizes
        request = {"MaxResults": page_size, "NextToken": token}
    raise AssertionError(f"ListGlossaries still issued a NextToken after {_PAGE_CAP} pages")


@tags("axis:happy-path", "cap:c3", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListGlossaries walked one item per page yields each glossary the caller created exactly once
    and in the order the unpaged listing gives them, so small pages show no gap, duplicate or reorder.
    """
    glue = ctx.client("glue")
    own: list[str] = []
    for label in ("north", "south", "east"):
        name = ctx.unique_name(f"sim2real-gloss-page-{label}-")
        made = glue.create_glossary(Name=name, Description=f"paging probe {label}")
        gid = made["Id"]
        assert GLOSSARY_ID.fullmatch(gid), (
            f"CreateGlossary returned an Id outside [a-z0-9]{{1,36}} ({len(gid)} chars)"
        )
        ctx.on_cleanup(_teardown(lambda g=gid: glue.delete_glossary(Identifier=g),
                                 "EntityNotFoundException"))
        own.append(gid)

    # A glossary just created may reach the listing late; wait until the full listing holds all three.
    deadline = time.monotonic() + 60
    while True:
        unpaged, _ = _walk(glue, 100)
        if set(own) <= set(unpaged):
            break
        if time.monotonic() > deadline:
            missing = sorted(set(own) - set(unpaged))
            raise AssertionError(f"{len(missing)} created glossaries never reached ListGlossaries")
        time.sleep(2)

    paged, paged_sizes = _walk(glue, 1)

    oversized = [n for n in paged_sizes if n > 1]
    assert not oversized, f"MaxResults=1 pages carried {oversized!r} items"
    paged_own = [g for g in paged if g in own]
    assert len(paged_own) == len(set(paged_own)), (
        f"a created glossary appeared twice across pages: {len(paged_own)} hits for "
        f"{len(set(paged_own))} distinct glossaries"
    )
    assert set(paged_own) == set(own), (
        f"single-item pages held {len(set(paged_own))} of the {len(own)} created glossaries"
    )
    unpaged_own = [g for g in unpaged if g in own]
    assert unpaged_own == paged_own, (
        "the paged walk gives the created glossaries at positions "
        f"{[unpaged_own.index(g) for g in paged_own]!r} of the unpaged order"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
