"""update-api-removing-quick-create-target-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-api-removing-quick-create-target-rejected"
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


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises, naming the response."""
    try:
        resp = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {sorted(resp)!r}")


def _wiring(v2, api_id: str) -> tuple:
    items = v2.get_integrations(ApiId=api_id)["Items"]
    routes = v2.get_routes(ApiId=api_id)["Items"]
    return (
        [(i["IntegrationId"], i["IntegrationType"], i["IntegrationUri"]) for i in items],
        [(r["RouteKey"], r["Target"]) for r in routes],
    )


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A quick-created API's Target can be replaced through UpdateApi but never removed: an empty
    Target is refused, and the integration and $default route stay as they were.

    Reference: https://docs.aws.amazon.com/apigatewayv2/latest/api-reference/apis-apiid.html
    """
    v2 = ctx.client("apigatewayv2")
    api_id = v2.create_api(
        Name=ctx.unique_name("sim2real-qcrm-"),
        ProtocolType="HTTP",
        Target="https://example.com/one",
        DisableExecuteApiEndpoint=True,
        Tags={"sim2real": CHECK},
    )["ApiId"]
    ctx.on_cleanup(_teardown(lambda: v2.delete_api(ApiId=api_id), "NotFoundException"))
    assert v2.get_api(ApiId=api_id)["DisableExecuteApiEndpoint"] is True, "endpoint left enabled"

    v2.update_api(ApiId=api_id, Target="https://example.com/two")
    before = _wiring(v2, api_id)
    ints, routes = before
    assert len(ints) == 1 and ints[0][1:] == ("HTTP_PROXY", "https://example.com/two"), (
        f"replacing the target gave integrations {ints!r}"
    )
    assert routes == [("$default", f"integrations/{ints[0][0]}")], f"routes are {routes!r}"

    got = _refusal(lambda: v2.update_api(ApiId=api_id, Target=""))
    assert got == (
        "BadRequestException",
        "This API was created via quick create. The target cannot be removed.",
    ), f"removing the target answered {got!r}"

    after = _wiring(v2, api_id)
    assert after == before, f"the refused removal changed the wiring: {before!r} -> {after!r}"

    v2.update_api(ApiId=api_id, Target="https://example.com/three")
    final = v2.get_integration(ApiId=api_id, IntegrationId=ints[0][0])
    assert final["IntegrationUri"] == "https://example.com/three", (
        f"the target was not replaceable after the refusal: {final['IntegrationUri']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
