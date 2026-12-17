"""list-glossary-terms-small-pages-cover-unpaged-listing-once."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-glossary-terms-small-pages-cover-unpaged-listing-once"
GROUP = "business-context"
SERVICES = ["glue"]

_TERMS = ("revenue", "churn", "backlog", "margin", "cohort")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _delete_glossary(glue, glossary_id: str) -> None:
    """DeleteGlossary, waiting out the conflict while just-deleted terms still count against it."""
    for attempt in range(10):
        try:
            glue.delete_glossary(Identifier=glossary_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "EntityNotFoundException":
                return
            if code != "ConflictException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))


def _pages(glue, glossary_id: str, size: int) -> list:
    """Every page of ListGlossaryTerms at page size ``size``, as lists of term ids."""
    pages: list = []
    kwargs = {"GlossaryIdentifier": glossary_id, "MaxResults": size}
    for _ in range(50):
        page = glue.list_glossary_terms(**kwargs)
        pages.append([t["Id"] for t in page.get("Items", [])])
        token = page.get("NextToken")
        if not token:
            return pages
        kwargs["NextToken"] = token
    raise AssertionError(f"ListGlossaryTerms at MaxResults={size} kept returning NextToken over 50 pages")


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Paging a glossary's terms two at a time returns every term of the unpaged listing exactly
    once, no page larger than the page size, and the walk ends on a page with no NextToken.

    Reference: https://docs.aws.amazon.com/glue/latest/webapi/API_ListGlossaryTerms.html
    """
    glue = ctx.client("glue")
    glossary_id = glue.create_glossary(Name=ctx.unique_name("sim2real-gpage-"))["Id"]
    ctx.on_cleanup(lambda: _delete_glossary(glue, glossary_id))

    created = set()
    for word in _TERMS:
        term_id = glue.create_glossary_term(
            GlossaryIdentifier=glossary_id, Name=f"{word}-{ctx.unique_name('t')[-8:]}",
            ShortDescription=f"definition of {word}",
        )["Id"]
        ctx.on_cleanup(_teardown(lambda tid=term_id: glue.delete_glossary_term(Identifier=tid),
                                 "EntityNotFoundException"))
        created.add(term_id)
    assert len(created) == len(_TERMS), f"{len(_TERMS)} creates returned {len(created)} distinct term ids"

    left = ctx.time_left() or 120.0
    deadline = time.monotonic() + max(20.0, min(90.0, left - 30.0))
    while True:
        unpaged = [tid for page in _pages(glue, glossary_id, 100) for tid in page]
        if set(unpaged) >= created:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"unpaged listing never showed all created terms; it held {sorted(unpaged)!r}")
        time.sleep(2.0)
    assert len(unpaged) == len(set(unpaged)) and set(unpaged) == created, (
        f"unpaged listing held {len(unpaged)} id(s) {sorted(unpaged)!r}; expected exactly the {len(created)} created"
    )

    small = _pages(glue, glossary_id, 2)
    sizes = [len(p) for p in small]
    assert all(s <= 2 for s in sizes), f"a page exceeded MaxResults=2; page sizes were {sizes!r}"
    assert len(small) >= 3, f"5 terms at MaxResults=2 came back in {len(small)} page(s) {sizes!r}, expected at least 3"
    joined = [tid for page in small for tid in page]
    assert len(joined) == len(set(joined)), f"a term appeared on two pages; pages were {small!r}"
    assert set(joined) == set(unpaged), (
        f"paged ids {sorted(joined)!r} differ from the unpaged listing {sorted(unpaged)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
