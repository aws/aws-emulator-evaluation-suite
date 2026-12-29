"""list-forms-small-pages-concatenate-to-unpaged-set."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-forms-small-pages-concatenate-to-unpaged-set"
GROUP = "pagination"
SERVICES = ["amplifyuibuilder"]

_ENV = "pagingenv"
_FORMS = 3


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _new_app(ctx) -> str:
    amplify = ctx.client("amplify")
    app_id = amplify.create_app(
        name=ctx.unique_name("sim2real-uibpage-"), tags={"sim2real": CHECK}
    )["app"]["appId"]
    ctx.on_cleanup(
        _teardown(lambda a=app_id: amplify.delete_app(appId=a), "NotFoundException")
    )
    assert re.fullmatch(r"d[a-z0-9]{1,19}", app_id), (
        f"CreateApp appId {app_id!r} is not 'd' then lowercase alphanumerics, at most 20"
    )
    return app_id


def _walk(uib, app_id: str, page_size: int | None, ctx) -> list[list[str]]:
    """Every page of ListForms in order, as lists of form ids."""
    pages: list[list[str]] = []
    token = None
    while (ctx.time_left() or 900.0) > 30:
        kwargs = {"maxResults": page_size} if page_size else {}
        if token:
            kwargs["nextToken"] = token
        page = uib.list_forms(appId=app_id, environmentName=_ENV, **kwargs)
        pages.append([entry["id"] for entry in page["entities"]])
        token = page.get("nextToken")
        if not token:
            return pages
    raise AssertionError(f"ListForms still paging when the budget ran out after {len(pages)} pages")


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListForms with maxResults 1 or 2 returns pages of at most that size whose concatenation holds
    every created form exactly once and equals the unpaged listing.
    """
    app_id = _new_app(ctx)
    uib = ctx.client("amplifyuibuilder")
    stem = re.sub(r"[^A-Za-z0-9]", "", ctx.unique_name("Pg"))

    created: set[str] = set()
    for i in range(_FORMS):
        form = uib.create_form(
            appId=app_id,
            environmentName=_ENV,
            formToCreate={
                "name": f"{stem}N{i}",
                "dataType": {"dataSourceType": "Custom", "dataTypeName": "Memo"},
                "formActionType": "create",
                "fields": {"memo": {"label": "Memo", "inputType": {"type": "TextField"}}},
                "style": {},
                "sectionalElements": {},
                "schemaVersion": "1.0",
                "tags": {"sim2real": CHECK},
            },
        )["entity"]
        ctx.on_cleanup(
            _teardown(
                lambda f=form["id"]: uib.delete_form(appId=app_id, environmentName=_ENV, id=f),
                "404",
            )
        )
        assert re.fullmatch(r"f-[A-Za-z0-9]{18}", form["id"]), (
            f"CreateForm id of length {len(form['id'])} is not 'f-' and 18 letters or digits"
        )
        created.add(form["id"])
    assert len(created) == _FORMS, f"expected {_FORMS} distinct form ids, got {sorted(created)!r}"

    # A listing read straight after the creates may lag; poll until every form is listed.
    deadline = time.monotonic() + min(120.0, max(10.0, (ctx.time_left() or 900.0) - 60))
    while True:
        unpaged = [fid for page in _walk(uib, app_id, None, ctx) for fid in page]
        if created <= set(unpaged):
            break
        if time.monotonic() > deadline:
            raise AssertionError(
                f"unpaged ListForms never listed all {_FORMS} forms; "
                f"missing {len(created - set(unpaged))}"
            )
        time.sleep(2)
    assert len(unpaged) == len(set(unpaged)), f"unpaged ListForms repeats an id: {unpaged!r}"

    for size in (1, 2):
        pages = _walk(uib, app_id, size, ctx)
        oversized = [len(p) for p in pages if len(p) > size]
        assert not oversized, f"maxResults={size} returned page sizes {[len(p) for p in pages]!r}"
        flat = [fid for page in pages for fid in page]
        assert len(flat) == len(set(flat)), (
            f"maxResults={size}: an id appears on two pages: {flat!r}"
        )
        assert created <= set(flat), (
            f"maxResults={size}: {len(created - set(flat))} created form(s) missing from the pages"
        )
        assert set(flat) == set(unpaged), (
            f"maxResults={size}: paged ids {sorted(flat)!r} differ from unpaged {sorted(unpaged)!r}"
        )
        assert len(pages) >= -(-len(created) // size), (
            f"maxResults={size}: {len(created)} forms fit in {len(pages)} page(s)"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
