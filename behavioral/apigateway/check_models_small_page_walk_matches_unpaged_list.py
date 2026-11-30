"""models-small-page-walk-matches-unpaged-list."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "models-small-page-walk-matches-unpaged-list"
GROUP = "pagination"
SERVICES = ["apigateway"]

_NAMES = ("Invoice", "LineItem", "Customer", "Refund", "Shipment")
_PAGE = 2


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes mean it is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _pages(ag, api_id: str, limit=None) -> list:
    """GetModels pages as lists of (id, name), following position until none is returned."""
    pages = []
    position = None
    for _ in range(40):
        kwargs = {"restApiId": api_id}
        if limit is not None:
            kwargs["limit"] = limit
        if position:
            kwargs["position"] = position
        resp = ag.get_models(**kwargs)
        pages.append([(m["id"], m["name"]) for m in resp.get("items", [])])
        position = resp.get("position")
        if not position:
            return pages
    raise AssertionError(f"GetModels kept returning a position after {len(pages)} pages")


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Walking one API's GetModels two at a time yields exactly the models of the unpaged list,
    every page within the limit and no model on two pages.
    """
    ag = ctx.client("apigateway")
    api_id = ag.create_rest_api(
        name=ctx.unique_name("sim2real-modelpage-api-"),
        endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK},
    )["id"]
    ctx.on_cleanup(_teardown(lambda: ag.delete_rest_api(restApiId=api_id), "NotFoundException"))

    created = {}
    for name in _NAMES:
        schema = {"type": "object", "title": name, "properties": {f"{name.lower()}Id": {"type": "string"}}}
        created[name] = ag.create_model(
            restApiId=api_id, name=name, contentType="application/json", schema=json.dumps(schema),
        )["id"]

    unpaged_pages = _pages(ag, api_id)
    unpaged = [entry for page in unpaged_pages for entry in page]
    listed_names = {name for _, name in unpaged}
    assert set(_NAMES) <= listed_names, f"the unpaged list names {sorted(listed_names)}, missing created models"
    for name, model_id in created.items():
        assert (model_id, name) in unpaged, f"model {name!r} is listed under a different id than CreateModel returned"

    paged_pages = _pages(ag, api_id, limit=_PAGE)
    sizes = [len(page) for page in paged_pages]
    assert all(size <= _PAGE for size in sizes), f"limit={_PAGE} returned page sizes {sizes}"
    paged = [entry for page in paged_pages for entry in page]
    assert len(paged) == len(set(paged)), f"the limit={_PAGE} walk listed {len(paged)} entries for {len(set(paged))} models"
    assert len(unpaged) == len(set(unpaged)), f"the unpaged list holds {len(unpaged)} entries for {len(set(unpaged))} models"
    assert sorted(paged) == sorted(unpaged), (
        f"the limit={_PAGE} walk returned {sorted(n for _, n in paged)}, the unpaged list {sorted(n for _, n in unpaged)}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
