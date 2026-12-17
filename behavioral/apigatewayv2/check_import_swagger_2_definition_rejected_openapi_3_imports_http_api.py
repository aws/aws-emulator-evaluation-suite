"""import-swagger-2-definition-rejected-openapi-3-imports-http-api."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "import-swagger-2-definition-rejected-openapi-3-imports-http-api"
GROUP = "import"
SERVICES = ["apigatewayv2"]

_PATHS = {
    "/books": {"get": {"responses": {"200": {"description": "the catalogue"}}}},
    "/books/{isbn}": {"delete": {
        "parameters": [{"name": "isbn", "in": "path", "required": True,
                        "schema": {"type": "string"}}],
        "responses": {"204": {"description": "removed"}},
    }},
}


def _api_names(agw) -> list[str]:
    names, token = [], None
    while True:
        page = agw.get_apis(**({"NextToken": token} if token else {}))
        names.extend(a["Name"] for a in page["Items"])
        token = page.get("NextToken")
        if not token:
            return names


def _route_keys(agw, api_id: str) -> list[str]:
    keys, token = [], None
    while True:
        page = agw.get_routes(ApiId=api_id, **({"NextToken": token} if token else {}))
        keys.extend(r["RouteKey"] for r in page["Items"])
        token = page.get("NextToken")
        if not token:
            return sorted(keys)


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:negative-classes",
    "concern:representation",
    "plane:control",
)
def run(ctx) -> None:
    """ImportApi refuses a Swagger 2.0 definition and creates no API, while the same paths as an
    OpenAPI 3.0 definition import as an HTTP API with one route per operation.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/http-api-open-api.html
    """
    agw = ctx.client("apigatewayv2")
    old_title = ctx.unique_name("sim2real-swg2-")
    new_title = ctx.unique_name("sim2real-oas3-")
    swagger = {"swagger": "2.0", "info": {"title": old_title, "version": "1"}, "paths": _PATHS}
    openapi = {"openapi": "3.0.1", "info": {"title": new_title, "version": "1"}, "paths": _PATHS}

    try:
        wrongly = agw.import_api(Body=json.dumps(swagger))
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
    else:
        ctx.on_cleanup(lambda: agw.delete_api(ApiId=wrongly["ApiId"]))
        raise AssertionError(
            f"a Swagger 2.0 definition imported as protocol {wrongly.get('ProtocolType')!r}"
        )
    assert got == (
        "BadRequestException",
        "Unable to build importer with provided input. Unable to determine OAS version",
    ), f"importing a Swagger 2.0 definition answered {got!r}"

    imported = agw.import_api(Body=json.dumps(openapi))
    api_id = imported["ApiId"]
    ctx.on_cleanup(lambda: agw.delete_api(ApiId=api_id))
    assert (imported["Name"], imported["ProtocolType"]) == (new_title, "HTTP"), (
        f"the OpenAPI 3.0 import produced {(imported['Name'], imported['ProtocolType'])!r}"
    )

    read = agw.get_api(ApiId=api_id)
    assert (read["ProtocolType"], read["RouteSelectionExpression"]) == (
        "HTTP", "$request.method $request.path"
    ), f"the imported API reads {(read['ProtocolType'], read['RouteSelectionExpression'])!r}"
    keys = _route_keys(agw, api_id)
    assert keys == ["DELETE /books/{isbn}", "GET /books"], (
        f"the imported API has routes {keys!r}"
    )

    names = _api_names(agw)
    assert new_title in names, "the imported API is missing from GetApis"
    assert old_title not in names, "the refused Swagger 2.0 import left an API in GetApis"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
