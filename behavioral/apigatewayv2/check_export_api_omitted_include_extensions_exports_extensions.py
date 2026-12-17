"""export-api-omitted-include-extensions-exports-extensions."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "export-api-omitted-include-extensions-exports-extensions"
GROUP = "export"
SERVICES = ["apigatewayv2"]

_EXT = "x-amazon-apigateway-"


def _teardown(undo, *not_found: str):
    """A cleanup calling ``undo()``; only the listed not-found codes mean already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _ext_keys(node) -> set[str]:
    """Every mapping key under ``node`` that names an API Gateway extension."""
    found: set[str] = set()
    if isinstance(node, dict):
        for key, val in node.items():
            if key.startswith(_EXT):
                found.add(key)
            found |= _ext_keys(val)
    elif isinstance(node, list):
        for item in node:
            found |= _ext_keys(item)
    return found


def _export(v2, api_id: str, **extra) -> dict:
    body = v2.export_api(ApiId=api_id, OutputType="JSON", Specification="OAS30", **extra)["body"]
    return json.loads(body.read())


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An export that leaves IncludeExtensions unset carries the API Gateway extensions, exactly as
    one asking for them does, while one that turns them off carries none.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/http-api-export.html
    """
    v2 = ctx.client("apigatewayv2")
    name = ctx.unique_name("sim2real-expext-")
    api_id = v2.create_api(Name=name, ProtocolType="HTTP", Tags={"sim2real": CHECK})["ApiId"]
    ctx.on_cleanup(_teardown(lambda: v2.delete_api(ApiId=api_id), "NotFoundException"))

    integ = v2.create_integration(
        ApiId=api_id,
        IntegrationType="HTTP_PROXY",
        IntegrationMethod="GET",
        IntegrationUri="https://example.com/orders",
        PayloadFormatVersion="1.0",
        TimeoutInMillis=12000,
    )["IntegrationId"]
    v2.create_route(ApiId=api_id, RouteKey="GET /orders", Target=f"integrations/{integ}")

    unset = _export(v2, api_id)
    asked = _export(v2, api_id, IncludeExtensions=True)
    refused = _export(v2, api_id, IncludeExtensions=False)

    op = unset["paths"]["/orders"]["get"]
    wired = op.get(f"{_EXT}integration")
    assert wired is not None, f"unset IncludeExtensions exported GET /orders without its integration: {op!r}"
    assert (wired["type"], wired["httpMethod"], wired["uri"], wired["timeoutInMillis"]) == (
        "http_proxy", "GET", "https://example.com/orders", 12000
    ), f"exported integration does not describe the one created: {wired!r}"

    assert unset["paths"] == asked["paths"], (
        f"unset and explicit IncludeExtensions exported different paths: {unset['paths']!r} vs "
        f"{asked['paths']!r}"
    )
    assert _ext_keys(unset) == _ext_keys(asked), (
        f"extension keys differ: unset {sorted(_ext_keys(unset))!r}, "
        f"explicit {sorted(_ext_keys(asked))!r}"
    )

    assert "get" in refused["paths"].get("/orders", {}), (
        f"IncludeExtensions=false dropped the route itself: {refused['paths']!r}"
    )
    assert _ext_keys(refused) == set(), (
        f"IncludeExtensions=false still exported {sorted(_ext_keys(refused))!r}"
    )
    assert refused["info"]["title"] == name, f"export title {refused['info']['title']!r} != {name!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
