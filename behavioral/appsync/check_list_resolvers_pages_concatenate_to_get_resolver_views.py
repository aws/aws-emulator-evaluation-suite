"""list-resolvers-pages-concatenate-to-get-resolver-views."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-resolvers-pages-concatenate-to-get-resolver-views"
GROUP = "resolvers"
SERVICES = ["appsync"]

_SDL = """
type Query {
  alpha: String
  bravo: String
  charlie: String
  delta: String
  echo: String
}
schema { query: Query }
"""

_JS_UNIT = """
export function request(ctx) {
  return { payload: ctx.info.fieldName };
}
export function response(ctx) {
  return ctx.result;
}
"""

_JS_PIPELINE = """
export function request(ctx) {
  return {};
}
export function response(ctx) {
  return ctx.prev.result;
}
"""

_RUNTIME = {"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _schema_active(appsync, api_id: str) -> None:
    appsync.start_schema_creation(apiId=api_id, definition=_SDL.encode())
    deadline = time.monotonic() + 120
    while True:
        status = appsync.get_schema_creation_status(apiId=api_id)
        if status["status"] in ("SUCCESS", "ACTIVE"):
            return
        assert status["status"] != "FAILED", f"schema creation failed: {status.get('details')!r}"
        assert time.monotonic() < deadline, f"schema still {status['status']!r} after 120 s"
        time.sleep(2)


def _pages(appsync, api_id: str, size: int | None) -> list[list]:
    pages, token = [], None
    while True:
        kwargs = {"apiId": api_id, "typeName": "Query"}
        if size is not None:
            kwargs["maxResults"] = size
        if token:
            kwargs["nextToken"] = token
        page = appsync.list_resolvers(**kwargs)
        pages.append(page["resolvers"])
        token = page.get("nextToken")
        if not token:
            return pages
        assert len(pages) <= 10, f"ListResolvers kept paging past 10 pages for 5 resolvers: {pages!r}"


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListResolvers in pages of two yields the unpaged listing, no resolver twice, and every
    listed unit, template and pipeline resolver equals its own GetResolver view member by member."""
    appsync = ctx.client("appsync")
    api_id = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-rslvpage-"), authenticationType="AWS_IAM",
        tags={"sim2real": CHECK},
    )["graphqlApi"]["apiId"]
    ctx.on_cleanup(_teardown(lambda: appsync.delete_graphql_api(apiId=api_id), "NotFoundException"))
    _schema_active(appsync, api_id)

    appsync.create_data_source(apiId=api_id, name="local", type="NONE")
    ctx.on_cleanup(_teardown(
        lambda: appsync.delete_data_source(apiId=api_id, name="local"), "NotFoundException",
    ))
    fn_id = appsync.create_function(
        apiId=api_id, name="lookup", dataSourceName="local", runtime=_RUNTIME, code=_JS_UNIT,
    )["functionConfiguration"]["functionId"]
    ctx.on_cleanup(_teardown(
        lambda: appsync.delete_function(apiId=api_id, functionId=fn_id), "NotFoundException",
    ))

    fields = ["alpha", "bravo", "charlie", "delta", "echo"]
    for field in fields[:3]:
        appsync.create_resolver(
            apiId=api_id, typeName="Query", fieldName=field, dataSourceName="local",
            runtime=_RUNTIME, code=_JS_UNIT,
        )
        ctx.on_cleanup(_teardown(
            lambda f=field: appsync.delete_resolver(apiId=api_id, typeName="Query", fieldName=f),
            "NotFoundException",
        ))
    appsync.create_resolver(
        apiId=api_id, typeName="Query", fieldName="delta", dataSourceName="local",
        requestMappingTemplate='{"version": "2018-05-29", "payload": "delta"}',
        responseMappingTemplate="$util.toJson($context.result)",
    )
    ctx.on_cleanup(_teardown(
        lambda: appsync.delete_resolver(apiId=api_id, typeName="Query", fieldName="delta"),
        "NotFoundException",
    ))
    appsync.create_resolver(
        apiId=api_id, typeName="Query", fieldName="echo", kind="PIPELINE",
        pipelineConfig={"functions": [fn_id]}, runtime=_RUNTIME, code=_JS_PIPELINE,
    )
    ctx.on_cleanup(_teardown(
        lambda: appsync.delete_resolver(apiId=api_id, typeName="Query", fieldName="echo"),
        "NotFoundException",
    ))

    paged = _pages(appsync, api_id, 2)
    sizes = [len(p) for p in paged]
    assert all(n <= 2 for n in sizes), f"maxResults=2 returned pages of sizes {sizes!r}"
    joined = [r for page in paged for r in page]
    joined_fields = [r["fieldName"] for r in joined]
    assert len(joined_fields) == len(set(joined_fields)), (
        f"paged listing returned a resolver twice: {joined_fields!r}"
    )
    unpaged = [r for page in _pages(appsync, api_id, None) for r in page]
    unpaged_fields = [r["fieldName"] for r in unpaged]
    assert sorted(joined_fields) == sorted(unpaged_fields) == fields, (
        f"paged fields {joined_fields!r} and unpaged fields {unpaged_fields!r}, expected {fields!r}"
    )
    by_field = {r["fieldName"]: r for r in unpaged}
    for item in joined:
        assert item == by_field[item["fieldName"]], (
            f"{item['fieldName']!r} differs between pages of two and the unpaged listing: "
            f"{item!r} vs {by_field[item['fieldName']]!r}"
        )

    for item in joined:
        got = appsync.get_resolver(
            apiId=api_id, typeName="Query", fieldName=item["fieldName"],
        )["resolver"]
        assert set(item) == set(got), (
            f"{item['fieldName']!r}: list members {sorted(item)!r} differ from get members {sorted(got)!r}"
        )
        for member in sorted(got):
            assert item[member] == got[member], (
                f"{item['fieldName']!r}.{member}: list has {item[member]!r}, get has {got[member]!r}"
            )

    kinds = {f: by_field[f]["kind"] for f in fields}
    assert kinds == {"alpha": "UNIT", "bravo": "UNIT", "charlie": "UNIT", "delta": "UNIT",
                     "echo": "PIPELINE"}, f"resolver kinds are {kinds!r}"
    assert by_field["echo"]["pipelineConfig"] == {"functions": [fn_id]}, (
        f"echo pipelineConfig is {by_field['echo'].get('pipelineConfig')!r}, expected the one function"
    )
    assert by_field["alpha"]["code"] == _JS_UNIT, "alpha's listed code is not the code it was given"
    assert by_field["delta"]["requestMappingTemplate"] == (
        '{"version": "2018-05-29", "payload": "delta"}'
    ), f"delta's request template is {by_field['delta'].get('requestMappingTemplate')!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
