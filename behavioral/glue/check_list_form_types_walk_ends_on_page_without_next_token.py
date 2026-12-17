"""list-form-types-walk-ends-on-page-without-next-token."""
from __future__ import annotations

import re
import time

from behavioral_harness import tags

CHECK = "list-form-types-walk-ends-on-page-without-next-token"
GROUP = "pagination"
SERVICES = ["glue"]

_PAGE_CAP = 20


def _walk(glue, page_size: int) -> list[list[dict]]:
    """Every page ListFormTypes serves, following NextToken until a page carries none."""
    pages: list[list[dict]] = []
    kwargs = {"MaxResults": page_size}
    while len(pages) < _PAGE_CAP:
        resp = glue.list_form_types(**kwargs)
        pages.append(resp["Items"])
        token = resp.get("NextToken")
        if token is None:
            return pages
        assert token, f"page {len(pages)} carried an empty NextToken {token!r}"
        kwargs["NextToken"] = token
    raise AssertionError(f"ListFormTypes still returned a NextToken after {_PAGE_CAP} pages")


def _ids(pages: list[list[dict]]) -> list[str]:
    return [item["Id"] for page in pages for item in page]


def _walk_until(glue, page_size: int, want_present: bool, form_type_id: str):
    """Walk the listing until the form type's presence matches ``want_present``."""
    deadline = time.monotonic() + 60
    while True:
        pages = _walk(glue, page_size)
        if (form_type_id in _ids(pages)) == want_present:
            return pages
        if time.monotonic() > deadline:
            raise AssertionError(
                f"form type presence never became {want_present} in the listing within 60 s"
            )
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A ListFormTypes walk ends on the one page without a NextToken, yields each form type once,
    and holds a newly put form type until it is deleted, so a client paging to the end sees it.

    Reference: https://docs.aws.amazon.com/glue/latest/webapi/API_ListFormTypes.html
    """
    glue = ctx.client("glue")
    name = "Sim2real" + ctx.unique_name("fwalk").replace("-", "")
    schema = f"structure {name} {{\n    owner: String\n    tier: Integer\n}}"
    put = glue.put_form_type(Name=name, Schema=schema)
    form_type_id = put["Id"]
    assert re.fullmatch(r"(?![.:])([\w.]+::)?[A-Z]\w*", form_type_id) and form_type_id.split("::")[-1] == name, (
        f"PutFormType returned Id {form_type_id!r}, expected an id ending in the form type's name {name!r}"
    )
    state = {"deleted": False}

    def _delete_unless_gone() -> None:
        if not state["deleted"]:
            glue.delete_form_type(Identifier=form_type_id)

    ctx.on_cleanup(_delete_unless_gone)
    assert put["Name"] == name, f"PutFormType echoed Name {put['Name']!r}, expected {name!r}"

    pages = _walk_until(glue, 50, True, form_type_id)
    ids = _ids(pages)
    repeated = sorted({i for i in ids if ids.count(i) > 1})
    assert not repeated, f"the walk served {len(repeated)} form type id(s) on more than one page"
    assert ids.count(form_type_id) == 1, (
        f"the new form type appeared {ids.count(form_type_id)} times in the walk, expected once"
    )
    own = [item for page in pages for item in page if item["Id"] == form_type_id]
    assert own[0]["Name"] == name, f"listed Name was {own[0]['Name']!r}, expected {name!r}"

    wide = _ids(_walk(glue, 100))
    assert wide.count(form_type_id) == 1, (
        f"a walk at MaxResults=100 served the new form type {wide.count(form_type_id)} times, expected once"
    )

    glue.delete_form_type(Identifier=form_type_id)
    state["deleted"] = True
    after = _ids(_walk_until(glue, 50, False, form_type_id))
    assert form_type_id not in after, "the deleted form type is still listed after the walk ended"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
