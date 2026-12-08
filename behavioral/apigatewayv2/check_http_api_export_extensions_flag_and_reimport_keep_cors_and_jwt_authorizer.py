"""http-api-export-extensions-flag-and-reimport-keep-cors-and-jwt-authorizer."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "http-api-export-extensions-flag-and-reimport-keep-cors-and-jwt-authorizer"
GROUP = "import-export"
SERVICES = ["apigatewayv2"]

_TAGS = {"sim2real:managed": "true", "sim2real:prefix": "sim2real-behav"}
_AUDIENCE = ["orders-client"]
_CORS = {
    "AllowOrigins": ["https://shop.example.com"],
    "AllowMethods": ["GET"],
    "AllowHeaders": ["authorization"],
    "MaxAge": 120,
}


def _teardown(undo, *not_found: str):
    """Run ``undo()`` as a cleanup; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _keys_with_prefix(node, prefix: str) -> set:
    """Every mapping key anywhere in ``node`` that starts with ``prefix``."""
    found = set()
    if isinstance(node, dict):
        for k, v in node.items():
            if isinstance(k, str) and k.startswith(prefix):
                found.add(k)
            found |= _keys_with_prefix(v, prefix)
    elif isinstance(node, list):
        for v in node:
            found |= _keys_with_prefix(v, prefix)
    return found


def _export(v2, api_id: str, include: bool) -> dict:
    body = v2.export_api(
        ApiId=api_id,
        Specification="OAS30",
        OutputType="JSON",
        ExportVersion="1.0",
        IncludeExtensions=include,
    )["body"]
    raw = body.read() if hasattr(body, "read") else body
    return json.loads(raw)


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ExportApi 1.0 with extensions carries the integration, CORS and JWT scheme; without them no
    x-amazon-apigateway key; importing the full export rebuilds the same CORS and authorizer.

    Reference: https://docs.aws.amazon.com/apigatewayv2/latest/api-reference/apis-apiid-exports-specification.html
    """
    v2 = ctx.client("apigatewayv2")
    idp = ctx.client("cognito-idp")
    # AWS reads the issuer's OIDC discovery document at create time, so the issuer is a real pool.
    pool_id = idp.create_user_pool(PoolName=ctx.unique_name("sim2real-behav-export-"),
                                   UserPoolTags=_TAGS)["UserPool"]["Id"]
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id),
                             "ResourceNotFoundException"))
    issuer = f"https://cognito-idp.{ctx.region}.amazonaws.com/{pool_id}"
    api = v2.create_api(
        Name=ctx.unique_name("sim2real-behav-export-"),
        ProtocolType="HTTP",
        CorsConfiguration=_CORS,
        Tags=_TAGS,
    )
    api_id = api["ApiId"]
    ctx.on_cleanup(_teardown(lambda: v2.delete_api(ApiId=api_id), "NotFoundException"))
    integ = v2.create_integration(
        ApiId=api_id,
        IntegrationType="HTTP_PROXY",
        IntegrationMethod="GET",
        IntegrationUri=api["ApiEndpoint"] + "/backend",
        PayloadFormatVersion="1.0",
    )["IntegrationId"]
    authz = v2.create_authorizer(
        ApiId=api_id,
        AuthorizerType="JWT",
        Name="orders-jwt",
        IdentitySource=["$request.header.Authorization"],
        JwtConfiguration={"Issuer": issuer, "Audience": _AUDIENCE},
    )["AuthorizerId"]
    v2.create_route(
        ApiId=api_id,
        RouteKey="GET /orders",
        Target=f"integrations/{integ}",
        AuthorizationType="JWT",
        AuthorizerId=authz,
    )

    full = _export(v2, api_id, True)
    op = full["paths"]["/orders"]["get"]
    integration = op.get("x-amazon-apigateway-integration") or {}
    assert (integration.get("type"), integration.get("httpMethod"), integration.get("uri")) == (
        "http_proxy", "GET", api["ApiEndpoint"] + "/backend"), (
        f"exported integration of GET /orders {integration!r}"
    )
    assert op.get("security") == [{"orders-jwt": []}], f"exported security of GET /orders {op.get('security')!r}"
    scheme = full["components"]["securitySchemes"]["orders-jwt"]
    jwt = scheme.get("x-amazon-apigateway-authorizer") or {}
    assert (jwt.get("type"), jwt.get("identitySource"), jwt.get("jwtConfiguration")) == (
        "jwt", "$request.header.Authorization", {"issuer": issuer, "audience": _AUDIENCE}), (
        f"exported JWT security scheme {scheme!r}"
    )
    cors = full.get("x-amazon-apigateway-cors")
    want_cors = {
        "allowOrigins": ["https://shop.example.com"],
        "allowMethods": ["GET"],
        "allowHeaders": ["authorization"],
        "maxAge": 120,
        "allowCredentials": False,
    }
    assert cors == want_cors, f"exported x-amazon-apigateway-cors {cors!r}, expected {want_cors!r}"

    bare = _export(v2, api_id, False)
    leaked = _keys_with_prefix(bare, "x-amazon-apigateway")
    assert leaked == set(), f"IncludeExtensions=false still exported {sorted(leaked)!r}"
    assert sorted(bare["paths"]) == ["/orders"] and "get" in bare["paths"]["/orders"], (
        f"IncludeExtensions=false must still export the route, got paths {bare.get('paths')!r}"
    )

    copy = v2.import_api(Body=json.dumps(full))
    copy_id = copy["ApiId"]
    ctx.on_cleanup(_teardown(lambda: v2.delete_api(ApiId=copy_id), "NotFoundException"))
    got_cors = v2.get_api(ApiId=copy_id).get("CorsConfiguration")
    assert got_cors == {**_CORS, "AllowCredentials": False}, (
        f"the re-imported API's CorsConfiguration {got_cors!r}"
    )
    authorizers = v2.get_authorizers(ApiId=copy_id)["Items"]
    shapes = [
        (a.get("Name"), a.get("AuthorizerType"), a.get("IdentitySource"), a.get("JwtConfiguration"))
        for a in authorizers
    ]
    assert shapes == [("orders-jwt", "JWT", ["$request.header.Authorization"],
                       {"Issuer": issuer, "Audience": _AUDIENCE})], (
        f"the re-imported API's authorizers {shapes!r}"
    )
    routes = v2.get_routes(ApiId=copy_id)["Items"]
    wiring = [(r["RouteKey"], r.get("AuthorizationType"), r.get("AuthorizerId")) for r in routes]
    assert wiring == [("GET /orders", "JWT", authorizers[0]["AuthorizerId"])], (
        f"the re-imported routes {wiring!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
