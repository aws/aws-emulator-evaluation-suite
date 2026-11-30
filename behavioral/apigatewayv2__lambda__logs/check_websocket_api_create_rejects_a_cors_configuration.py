"""websocket-api-create-rejects-a-cors-configuration."""

from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "websocket-api-create-rejects-a-cors-configuration"
GROUP = "negative-boundary"
SERVICES = ['apigatewayv2']

_PREFIX = "sim2real-flint-"
_TAGS = {"sim2real:managed": "true", "sim2real:prefix": "sim2real-flint"}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateApi rejects a WEBSOCKET protocol request that carries a CorsConfiguration and
    leaves no API behind: a WEBSOCKET API cannot carry CORS at all. A WEBSOCKET positive
    control without CorsConfiguration proves the rejection is attributable to that member alone.
    """
    gw = ctx.client("apigatewayv2")

    # --- positive control: WEBSOCKET without CorsConfiguration is accepted ----------
    control_name = ctx.unique_name(f"{_PREFIX}wsapi-control-")
    control = gw.create_api(Name=control_name, ProtocolType="WEBSOCKET",
                             RouteSelectionExpression="$request.body.action", Tags=_TAGS)
    control_id = control["ApiId"]
    ctx.on_cleanup(lambda: gw.delete_api(ApiId=control_id))
    assert control.get("ProtocolType") == "WEBSOCKET", (
        f"control: expected a WEBSOCKET API to be created, got {control!r}")

    # --- break exactly one thing: add a CorsConfiguration ----------------------------
    name = ctx.unique_name(f"{_PREFIX}wsapi-")
    try:
        created = gw.create_api(Name=name, ProtocolType="WEBSOCKET",
                                RouteSelectionExpression="$request.body.action",
                                CorsConfiguration={"AllowOrigins": ["https://example.com"]},
                                Tags=_TAGS)
    except ClientError as exc:
        error = exc.response["Error"]
        status = exc.response["ResponseMetadata"]["HTTPStatusCode"]
        assert (error["Code"], error["Message"], status) == (
            "BadRequestException", "Cors is not supported for WEBSOCKET protocolType ", 400), (
            f"expected 400/BadRequestException/Cors is not supported for WEBSOCKET protocolType, "
            f"got {status}/{error!r}")
    else:
        ctx.on_cleanup(lambda: _quiet(lambda: gw.delete_api(ApiId=created["ApiId"])))
        raise AssertionError(
            f"CreateApi accepted a CorsConfiguration on a WEBSOCKET request: {created!r}")
    found = [a for a in _list_apis(gw) if a.get("Name") == name]
    assert found == [], f"a rejected CreateApi still left an API behind: {found!r}"


def _list_apis(gw) -> list[dict]:
    items: list[dict] = []
    kw: dict = {}
    while True:
        page = gw.get_apis(**kw)
        items += page.get("Items") or []
        if not page.get("NextToken"):
            return items
        kw["NextToken"] = page["NextToken"]


def _quiet(fn) -> None:
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
