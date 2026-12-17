"""websocket-api-cors-allow-methods-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "websocket-api-cors-allow-methods-rejected"
GROUP = "cors"
SERVICES = ["apigatewayv2"]

_CORS = {"AllowMethods": ["GET", "POST"]}
_REFUSED = ("BadRequestException", "Cors is not supported for WEBSOCKET protocolType ")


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


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _api_names(agw) -> set[str]:
    names: set[str] = set()
    kwargs: dict = {}
    while True:
        page = agw.get_apis(**kwargs)
        names.update(a["Name"] for a in page["Items"])
        if not page.get("NextToken"):
            return names
        kwargs["NextToken"] = page["NextToken"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A CorsConfiguration carrying only AllowMethods is refused for a WEBSOCKET API on create and on
    update, leaving no API and no CORS behind; an HTTP API accepts and stores the same configuration.
    """
    agw = ctx.client("apigatewayv2")
    ws_name = ctx.unique_name("sim2real-agw2-wscors-")
    holder: dict = {}

    def create_with_cors():
        holder["api"] = agw.create_api(
            Name=ws_name,
            ProtocolType="WEBSOCKET",
            RouteSelectionExpression="$request.body.action",
            CorsConfiguration=_CORS,
            DisableExecuteApiEndpoint=True,
            Tags={"sim2real": CHECK},
        )
        ctx.on_cleanup(
            _teardown(lambda i=holder["api"]["ApiId"]: agw.delete_api(ApiId=i), "NotFoundException")
        )
        return holder["api"]

    got = _refusal(create_with_cors)
    assert got == _REFUSED, f"CreateApi WEBSOCKET with AllowMethods was answered {got!r}"
    assert ws_name not in _api_names(agw), "the refused WEBSOCKET create still left an API behind"

    ws_id = agw.create_api(
        Name=ws_name,
        ProtocolType="WEBSOCKET",
        RouteSelectionExpression="$request.body.action",
        DisableExecuteApiEndpoint=True,
        Tags={"sim2real": CHECK},
    )["ApiId"]
    ctx.on_cleanup(_teardown(lambda: agw.delete_api(ApiId=ws_id), "NotFoundException"))

    got = _refusal(lambda: agw.update_api(ApiId=ws_id, CorsConfiguration=_CORS))
    assert got == _REFUSED, f"UpdateApi WEBSOCKET with AllowMethods was answered {got!r}"
    ws = agw.get_api(ApiId=ws_id)
    assert "CorsConfiguration" not in ws, (
        f"the refused update left a CORS configuration: {ws.get('CorsConfiguration')!r}"
    )
    assert ws["ProtocolType"] == "WEBSOCKET", f"the API's protocol became {ws['ProtocolType']!r}"

    http_id = agw.create_api(
        Name=ctx.unique_name("sim2real-agw2-httpcors-"),
        ProtocolType="HTTP",
        CorsConfiguration=_CORS,
        DisableExecuteApiEndpoint=True,
        Tags={"sim2real": CHECK},
    )["ApiId"]
    ctx.on_cleanup(_teardown(lambda: agw.delete_api(ApiId=http_id), "NotFoundException"))
    methods = (agw.get_api(ApiId=http_id).get("CorsConfiguration") or {}).get("AllowMethods")
    assert sorted(methods or []) == ["GET", "POST"], (
        f"the HTTP API stored AllowMethods {methods!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
