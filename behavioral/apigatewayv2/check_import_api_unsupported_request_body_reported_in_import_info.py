"""import-api-unsupported-request-body-reported-in-import-info."""
from __future__ import annotations

import json
import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "import-api-unsupported-request-body-reported-in-import-info"
GROUP = "import"
SERVICES = ["apigatewayv2"]


def _definition(title: str, with_body: bool) -> str:
    """An OpenAPI 3.0 document with one POST route; ``with_body`` adds a request body schema."""
    operation: dict = {"responses": {"200": {"description": "accepted"}}}
    doc: dict = {
        "openapi": "3.0.1",
        "info": {"title": title, "version": "1.0"},
        "paths": {"/orders": {"post": operation}},
    }
    if with_body:
        operation["requestBody"] = {
            "content": {"application/json": {"schema": {"$ref": "#/components/schemas/Order"}}}
        }
        doc["components"] = {
            "schemas": {"Order": {"type": "object", "properties": {"sku": {"type": "string"}}}}
        }
    return json.dumps(doc)


def _teardown(undo, *not_found: str):
    """Run ``undo()`` at cleanup; only the API's own not-found code counts as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _route_keys(agw, api_id: str) -> set:
    keys, token = set(), None
    while True:
        page = agw.get_routes(ApiId=api_id, **({"NextToken": token} if token else {}))
        keys |= {r["RouteKey"] for r in page.get("Items", [])}
        token = page.get("NextToken")
        if not token:
            return keys


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Importing an HTTP API whose route has a request body, which HTTP APIs do not validate,
    imports under failOnWarnings and lists the ignored keys in ImportInfo; a bodyless twin does not.
    """
    agw = ctx.client("apigatewayv2")

    with_body = agw.import_api(
        Body=_definition(ctx.unique_name("sim2real-impinfo-"), True), FailOnWarnings=True
    )
    body_id = with_body["ApiId"]
    ctx.on_cleanup(_teardown(lambda: agw.delete_api(ApiId=body_id), "NotFoundException"))
    assert re.fullmatch(r"[a-z0-9]{10}", body_id), (
        f"the API id {body_id!r} is not ten lower-case letters or digits"
    )

    plain = agw.import_api(
        Body=_definition(ctx.unique_name("sim2real-impplain-"), False), FailOnWarnings=True
    )
    plain_id = plain["ApiId"]
    ctx.on_cleanup(_teardown(lambda: agw.delete_api(ApiId=plain_id), "NotFoundException"))
    assert re.fullmatch(r"[a-z0-9]{10}", plain_id), (
        f"the API id {plain_id!r} is not ten lower-case letters or digits"
    )

    kind = with_body.get("ProtocolType")
    assert kind == "HTTP", f"the import made a {kind!r} API"
    info = sorted(with_body.get("ImportInfo") or [])
    assert info == [
        "components: key [schemas] will be ignored by API Gateway",
        "paths./orders.post: key [requestBody] will be ignored by API Gateway",
    ], f"ImportInfo for the ignored request body was {with_body.get('ImportInfo')!r}"
    assert not with_body.get("Warnings"), (
        f"an ignored property is info, yet the import reported warnings {with_body['Warnings']!r}"
    )
    assert "ImportInfo" not in plain, f"the bodyless import reported {plain['ImportInfo']!r}"

    keys = _route_keys(agw, body_id)
    assert keys == {"POST /orders"}, f"the import created routes {sorted(keys)!r}"
    models = agw.get_models(ApiId=body_id).get("Items", [])
    assert models == [], (
        f"the ignored components.schemas still became models {[m.get('Name') for m in models]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
