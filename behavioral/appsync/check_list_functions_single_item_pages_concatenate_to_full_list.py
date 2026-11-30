"""list-functions-single-item-pages-concatenate-to-full-list."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-functions-single-item-pages-concatenate-to-full-list"
GROUP = "pagination"
SERVICES = ["appsync"]

_FUNCTION_NAMES = ("stepAlpha", "stepBravo", "stepCharlie")

_JS_CODE = (
    "export function request(ctx) { return { payload: ctx.args }; }\n"
    "export function response(ctx) { return ctx.result; }\n"
)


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


def _walk(appsync, api_id: str, page_size: int | None) -> list[list[dict]]:
    """Every ListFunctions page in order, following nextToken to its end."""
    pages: list[list[dict]] = []
    token = None
    for _ in range(50):
        kwargs = {"apiId": api_id}
        if page_size is not None:
            kwargs["maxResults"] = page_size
        if token:
            kwargs["nextToken"] = token
        resp = appsync.list_functions(**kwargs)
        pages.append(resp["functions"])
        token = resp.get("nextToken")
        if not token:
            return pages
    raise AssertionError(f"ListFunctions still returned a nextToken after {len(pages)} pages")


def _converged(appsync, api_id: str, want: set[str]) -> list[dict]:
    """The unpaged listing once it holds every function id in ``want``."""
    deadline = time.monotonic() + 60
    while True:
        listed = [f for page in _walk(appsync, api_id, None) for f in page]
        if want <= {f["functionId"] for f in listed}:
            return listed
        if time.monotonic() > deadline:
            raise AssertionError(
                f"after 60s the listing held {len(listed)} function(s), missing "
                f"{len(want - {f['functionId'] for f in listed})} of {len(want)} created"
            )
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListFunctions read one item per page yields every function of the API exactly once, each page
    holding at most one item, and the pages concatenate to the same records the unpaged list returns.
    """
    appsync = ctx.client("appsync")
    api = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-fnpages-"),
        authenticationType="AWS_IAM",
        tags={"sim2real": CHECK},
    )["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(
        _teardown(lambda: appsync.delete_graphql_api(apiId=api_id), "NotFoundException")
    )

    appsync.create_data_source(apiId=api_id, name="passThrough", type="NONE")
    ctx.on_cleanup(
        _teardown(
            lambda: appsync.delete_data_source(apiId=api_id, name="passThrough"),
            "NotFoundException",
        )
    )

    created: dict[str, str] = {}
    for fn_name in _FUNCTION_NAMES:
        fn = appsync.create_function(
            apiId=api_id,
            name=fn_name,
            dataSourceName="passThrough",
            runtime={"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"},
            code=_JS_CODE,
        )["functionConfiguration"]
        ctx.on_cleanup(
            _teardown(
                lambda fid=fn["functionId"]: appsync.delete_function(apiId=api_id, functionId=fid),
                "NotFoundException",
            )
        )
        created[fn["functionId"]] = fn_name

    unpaged = _converged(appsync, api_id, set(created))
    by_id = {f["functionId"]: f for f in unpaged}
    assert len(by_id) == len(unpaged), (
        f"the unpaged list repeated a function: {len(unpaged)} rows for {len(by_id)} ids"
    )
    assert set(by_id) == set(created), (
        f"the API's own list holds {len(by_id)} function(s), expected exactly the "
        f"{len(created)} created: names {sorted(f['name'] for f in unpaged)!r}"
    )

    pages = _walk(appsync, api_id, 1)
    sizes = [len(p) for p in pages]
    assert all(size <= 1 for size in sizes), f"maxResults=1 returned page sizes {sizes!r}"
    paged = [f for page in pages for f in page]
    paged_ids = [f["functionId"] for f in paged]
    assert len(paged_ids) == len(set(paged_ids)), (
        f"a function appeared on two pages: names in page order "
        f"{[created.get(i, '?') for i in paged_ids]!r}"
    )
    assert set(paged_ids) == set(created), (
        f"the pages hold {sorted(created.get(i, '?') for i in paged_ids)!r}, expected "
        f"{sorted(_FUNCTION_NAMES)!r}"
    )
    for item in paged:
        assert item == by_id[item["functionId"]], (
            f"function {item['name']!r} differs between its page and the unpaged list: "
            f"{sorted(k for k in item if item.get(k) != by_id[item['functionId']].get(k))!r}"
        )
    assert {f["name"] for f in paged} == set(_FUNCTION_NAMES), (
        f"paged names {sorted(f['name'] for f in paged)!r}, expected {sorted(_FUNCTION_NAMES)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
