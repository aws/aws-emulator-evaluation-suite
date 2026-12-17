"""update-api-target-rewrites-quick-create-integration-uri-and-type."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-api-target-rewrites-quick-create-integration-uri-and-type"
GROUP = "quick-create"
SERVICES = ["apigatewayv2"]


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


def _backend(ctx, agw, prefix: str) -> str:
    """An HTTP API with its default endpoint off; its endpoint URL."""
    created = agw.create_api(
        Name=ctx.unique_name(prefix),
        ProtocolType="HTTP",
        DisableExecuteApiEndpoint=True,
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_teardown(lambda i=created["ApiId"]: agw.delete_api(ApiId=i), "NotFoundException"))
    return created["ApiEndpoint"]


def _integration(agw, api_id: str) -> dict:
    items = agw.get_integrations(ApiId=api_id)["Items"]
    assert len(items) == 1, f"a quick-created API should hold one integration, found {len(items)}"
    return items[0]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """UpdateApi Target rewrites the quick-created integration in place: a new URL changes its URI,
    and a Lambda function ARN turns it into AWS_PROXY (POST, payload 2.0) behind the same route.
    """
    agw = ctx.client("apigatewayv2")
    first = _backend(ctx, agw, "sim2real-agw2-tgt-one-") + "/first"
    second = _backend(ctx, agw, "sim2real-agw2-tgt-two-") + "/second"

    api_id = agw.create_api(
        Name=ctx.unique_name("sim2real-agw2-tgt-front-"),
        ProtocolType="HTTP",
        Target=first,
        DisableExecuteApiEndpoint=True,
        Tags={"sim2real": CHECK},
    )["ApiId"]
    ctx.on_cleanup(_teardown(lambda: agw.delete_api(ApiId=api_id), "NotFoundException"))

    original = _integration(agw, api_id)
    assert (original["IntegrationType"], original["IntegrationUri"]) == ("HTTP_PROXY", first), (
        f"quick create made {original['IntegrationType']!r} {original['IntegrationUri']!r}"
    )
    routes = agw.get_routes(ApiId=api_id)["Items"]
    assert [(r["RouteKey"], r["Target"]) for r in routes] == [
        ("$default", f"integrations/{original['IntegrationId']}")
    ], f"quick create made routes {routes!r}"

    agw.update_api(ApiId=api_id, Target=second)
    moved = agw.get_integration(ApiId=api_id, IntegrationId=original["IntegrationId"])
    assert (moved["IntegrationType"], moved["IntegrationUri"]) == ("HTTP_PROXY", second), (
        f"after a new URL Target the integration is {moved['IntegrationType']!r} "
        f"{moved['IntegrationUri']!r}"
    )

    function_arn = (
        f"arn:aws:lambda:{ctx.region}:{ctx.account}:function:"
        f"{ctx.unique_name('sim2real-agw2-tgt-fn-')}"
    )
    agw.update_api(ApiId=api_id, Target=function_arn)
    lam = _integration(agw, api_id)
    assert lam["IntegrationId"] == original["IntegrationId"], (
        "a Lambda Target replaced the quick-created integration instead of updating it"
    )
    shape = (lam["IntegrationType"], lam["IntegrationMethod"], lam["PayloadFormatVersion"])
    assert shape == ("AWS_PROXY", "POST", "2.0"), f"a Lambda Target produced {shape!r}"
    assert lam["IntegrationUri"] == function_arn, (
        f"a Lambda Target left the integration URI shaped {lam['IntegrationUri'][:20]!r}..."
    )
    routes_after = agw.get_routes(ApiId=api_id)["Items"]
    assert [(r["RouteKey"], r["Target"]) for r in routes_after] == [
        ("$default", f"integrations/{original['IntegrationId']}")
    ], f"the route no longer targets the rewritten integration: {routes_after!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
