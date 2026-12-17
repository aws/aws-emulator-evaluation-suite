"""update-api-target-sets-quick-create-integration-type."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-api-target-sets-quick-create-integration-type"
GROUP = "quick-create"
SERVICES = ["apigatewayv2"]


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


def _managed(v2, api_id: str) -> dict:
    items = v2.get_integrations(ApiId=api_id)["Items"]
    assert len(items) == 1, f"a quick-created API should hold one integration, got {len(items)}"
    return items[0]


def _default_route_target(v2, api_id: str) -> str:
    routes = v2.get_routes(ApiId=api_id)["Items"]
    keys = [r["RouteKey"] for r in routes]
    assert keys == ["$default"], f"quick-created routes are {keys!r}, expected ['$default']"
    return routes[0]["Target"]


def _exported_type(v2, api_id: str) -> str:
    body = v2.export_api(ApiId=api_id, OutputType="JSON", Specification="OAS30")["body"]
    doc = json.loads(body.read())
    return doc["paths"]["/$default"]["x-amazon-apigateway-any-method"][
        "x-amazon-apigateway-integration"
    ]["type"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """UpdateApi's Target rewrites the quick-create integration in place: a function ARN makes it
    AWS_PROXY, a URL makes it HTTP_PROXY, and the $default route keeps targeting it.

    Reference: https://docs.aws.amazon.com/apigatewayv2/latest/api-reference/apis-apiid.html
    """
    v2 = ctx.client("apigatewayv2")
    api_id = v2.create_api(
        Name=ctx.unique_name("sim2real-qctgt-"),
        ProtocolType="HTTP",
        Target="https://example.com/start",
        DisableExecuteApiEndpoint=True,
        Tags={"sim2real": CHECK},
    )["ApiId"]
    ctx.on_cleanup(_teardown(lambda: v2.delete_api(ApiId=api_id), "NotFoundException"))
    assert v2.get_api(ApiId=api_id)["DisableExecuteApiEndpoint"] is True, "endpoint left enabled"

    start = _managed(v2, api_id)
    integ_id = start["IntegrationId"]
    assert (start["IntegrationType"], start["IntegrationUri"], start["ApiGatewayManaged"]) == (
        "HTTP_PROXY", "https://example.com/start", True
    ), f"quick create made {start!r}"
    assert _default_route_target(v2, api_id) == f"integrations/{integ_id}"

    fn_arn = (
        f"arn:aws:lambda:{ctx.region}:{ctx.account}:function:"
        f"{ctx.unique_name('sim2real-qctgt-fn-')}"
    )
    v2.update_api(ApiId=api_id, Target=fn_arn)
    to_fn = v2.get_integration(ApiId=api_id, IntegrationId=integ_id)
    assert (to_fn["IntegrationType"], to_fn["IntegrationUri"]) == ("AWS_PROXY", fn_arn), (
        f"a function ARN target left the integration as {to_fn['IntegrationType']!r} "
        f"with a URI of length {len(to_fn.get('IntegrationUri', ''))}"
    )
    assert (to_fn["IntegrationMethod"], to_fn["PayloadFormatVersion"]) == ("POST", "2.0"), (
        f"function target method/payload: {to_fn['IntegrationMethod']!r}, "
        f"{to_fn['PayloadFormatVersion']!r}"
    )
    assert _exported_type(v2, api_id) == "aws_proxy", "export does not show the AWS_PROXY switch"
    assert _managed(v2, api_id)["IntegrationId"] == integ_id, "the switch replaced the integration"

    v2.update_api(ApiId=api_id, Target="https://example.com/back")
    to_url = v2.get_integration(ApiId=api_id, IntegrationId=integ_id)
    assert (to_url["IntegrationType"], to_url["IntegrationUri"]) == (
        "HTTP_PROXY", "https://example.com/back"
    ), f"a URL target left the integration as {to_url['IntegrationType']!r} {to_url['IntegrationUri']!r}"
    assert (to_url["IntegrationMethod"], to_url["PayloadFormatVersion"]) == ("ANY", "1.0"), (
        f"URL target method/payload: {to_url['IntegrationMethod']!r}, {to_url['PayloadFormatVersion']!r}"
    )
    assert _exported_type(v2, api_id) == "http_proxy", "export does not show the HTTP_PROXY switch"
    assert _default_route_target(v2, api_id) == f"integrations/{integ_id}", (
        "the $default route no longer targets the quick-create integration"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
