"""list-glossary-terms-item-agrees-with-get-glossary-term."""
from __future__ import annotations

import datetime
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-glossary-terms-item-agrees-with-get-glossary-term"
GROUP = "glossary"
SERVICES = ["glue"]

_SHARED = ("CreatedAt", "Id", "Name", "ShortDescription", "UpdatedAt")


def _drop(fn, *gone: str):
    """Cleanup that runs ``fn`` and tolerates only the resource's own not-found codes."""
    def undo() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise
    return undo


def _terms(glue, glossary_id: str) -> dict:
    """Every ListGlossaryTerms item of the glossary, read one item per page, keyed by id."""
    items: dict = {}
    token = None
    for _ in range(20):
        kwargs = {"GlossaryIdentifier": glossary_id, "MaxResults": 1}
        if token:
            kwargs["NextToken"] = token
        page = glue.list_glossary_terms(**kwargs)
        for item in page["Items"]:
            assert item["Id"] not in items, f"a term was listed twice: {item['Name']!r}"
            items[item["Id"]] = item
        token = page.get("NextToken")
        if not token:
            return items
    raise AssertionError(f"ListGlossaryTerms still paging after 20 pages of one item: {items!r}")


def _agreeing(glue, glossary_id: str, want: dict, budget_s: float = 60.0):
    """Poll until each term's list item matches its GetGlossaryTerm and ``want`` descriptions."""
    deadline = time.monotonic() + budget_s
    while True:
        items = _terms(glue, glossary_id)
        gets = {tid: glue.get_glossary_term(Identifier=tid) for tid in want}
        diff = {
            tid: {k: (items[tid][k], gets[tid][k]) for k in _SHARED
                  if items[tid][k] != gets[tid][k]}
            for tid in want if tid in items
        }
        settled = all(gets[tid]["ShortDescription"] == d for tid, d in want.items())
        if settled and set(want) <= set(items) and not any(diff.values()):
            for tid in want:
                for k in ("CreatedAt", "UpdatedAt"):
                    assert isinstance(items[tid][k], datetime.datetime), (
                        f"list item {k} is a {type(items[tid][k]).__name__}, not a timestamp"
                    )
            return items, gets
        if time.monotonic() > deadline:
            raise AssertionError(f"list and get still disagree after {budget_s}s: {diff!r}")
        time.sleep(1)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Each ListGlossaryTerms item carries the same id, name, short description and timestamps
    as GetGlossaryTerm; both follow an UpdateGlossaryTerm, which advances only its UpdatedAt.

    Reference: https://docs.aws.amazon.com/glue/latest/webapi/API_ListGlossaryTerms.html
    """
    glue = ctx.client("glue")
    glossary_id = glue.create_glossary(
        Name=ctx.unique_name("sim2real-lgta-gl-"), Description="warehouse vocabulary",
    )["Id"]
    ctx.on_cleanup(_drop(lambda: glue.delete_glossary(Identifier=glossary_id),
                         "EntityNotFoundException"))

    want: dict = {}
    names = {}
    for label, short in (("pallet", "a flat transport structure"),
                         ("bin", "a fixed storage location")):
        name = ctx.unique_name(f"sim2real-lgta-{label}-")
        term = glue.create_glossary_term(
            GlossaryIdentifier=glossary_id, Name=name, ShortDescription=short,
            LongDescription=f"{label} as used by the receiving team",
        )
        ctx.on_cleanup(_drop(lambda t=term["Id"]: glue.delete_glossary_term(Identifier=t),
                             "EntityNotFoundException"))
        assert term["GlossaryId"] == glossary_id, "the created term names another glossary"
        want[term["Id"]] = short
        names[term["Id"]] = name

    items, gets = _agreeing(glue, glossary_id, want)
    assert set(items) == set(want), f"the glossary lists {len(items)} terms, expected {len(want)}"
    for tid, item in items.items():
        assert item["Name"] == names[tid], f"term listed as {item['Name']!r}, created {names[tid]!r}"

    changed, untouched = list(want)
    before = {tid: (gets[tid]["CreatedAt"], gets[tid]["UpdatedAt"]) for tid in want}
    want[changed] = "a flat structure moved by forklift"
    glue.update_glossary_term(Identifier=changed, ShortDescription=want[changed])
    items, gets = _agreeing(glue, glossary_id, want)
    assert items[changed]["ShortDescription"] == "a flat structure moved by forklift", (
        f"listed short description after update is {items[changed]['ShortDescription']!r}"
    )
    assert gets[changed]["UpdatedAt"] > before[changed][1], (
        f"the updated term's UpdatedAt went from {before[changed][1]!r} "
        f"to {gets[changed]['UpdatedAt']!r}, expected it to advance"
    )
    assert gets[changed]["CreatedAt"] == before[changed][0], (
        f"the updated term's CreatedAt changed to {gets[changed]['CreatedAt']!r}"
    )
    got_untouched = (gets[untouched]["CreatedAt"], gets[untouched]["UpdatedAt"])
    assert got_untouched == before[untouched], (
        f"the untouched term's timestamps went from {before[untouched]!r} to {got_untouched!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
