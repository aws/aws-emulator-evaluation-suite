"""list-form-types-pages-concatenate-to-full-list."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-form-types-pages-concatenate-to-full-list"
GROUP = "pagination"
SERVICES = ["glue"]

_MAX_PAGES = 40


def _forget_form_type(glue, name: str) -> None:
    try:
        glue.delete_form_type(Identifier=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "EntityNotFoundException":
            raise


def _walk(glue, page_size: int, mine: set[str]) -> tuple[list[str], int]:
    """Every form type id ListFormTypes returns at ``page_size`` per page, and the page count."""
    ids: list[str] = []
    token = None
    pages = 0
    while True:
        kwargs = {"MaxResults": page_size}
        if token:
            kwargs["NextToken"] = token
        resp = glue.list_form_types(**kwargs)
        pages += 1
        # MaxResults bounds the account-defined form types on a page; built-in ones are not counted.
        on_page = sum(1 for item in resp["Items"] if item["Id"] in mine)
        assert on_page <= page_size, (
            f"a page of MaxResults={page_size} held {on_page} of the created form types"
        )
        ids.extend(item["Id"] for item in resp["Items"])
        token = resp.get("NextToken")
        if not token:
            return ids, pages
        assert pages < _MAX_PAGES, f"ListFormTypes at MaxResults={page_size} ran past {_MAX_PAGES} pages"


def _await_listed(glue, mine: set[str]) -> None:
    """Poll the 100-per-page listing until it holds every created form type; a deadline raises."""
    deadline = time.monotonic() + 60
    while True:
        whole, _ = _walk(glue, 100, mine)
        missing = sorted(mine - set(whole))
        if not missing:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"{len(missing)} created form type(s) still unlisted 60 s after PutFormType")
        time.sleep(2)


@tags("axis:happy-path", "cap:c3", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListFormTypes at MaxResults=2 holds at most two of three created form types a page, and its
    pages, with no id twice, hold each created form type the 100-per-page listing holds.
    """
    glue = ctx.client("glue")
    created = []
    for _ in range(3):
        name = ctx.unique_name("Sim2realPaged")
        glue.put_form_type(Name=name, Schema=f"structure {name} {{\n    label: String\n}}")
        ctx.on_cleanup(lambda n=name: _forget_form_type(glue, n))
        created.append(name)
    mine = set(created)

    _await_listed(glue, mine)

    paged, pages = _walk(glue, 2, mine)
    assert pages >= 2, f"three created form types at MaxResults=2 came back in {pages} page(s)"
    repeated = sorted({i for i in paged if paged.count(i) > 1})
    assert repeated == [], f"the paged listing returned these ids more than once: {repeated!r}"
    paged_mine = sorted(i for i in paged if i in mine)
    assert paged_mine == sorted(mine), (
        f"the pages at MaxResults=2 hold {paged_mine!r} of the created form types {sorted(mine)!r}"
    )

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
