"""update-websocket-api-cors-configuration-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-websocket-api-cors-configuration-rejected"
GROUP = "api-settings"
SERVICES = ["apigatewayv2"]

_LABELS = {"sim2real": CHECK}
_CORS = {
    "AllowOrigins": ["https://example.com"],
    "AllowMethods": ["GET"],
    "MaxAge": 600,
}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple:
    """``(code, message)`` of the error ``fn()`` raises; a call that succeeds fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _api(ctx, agw, protocol: str, **extra) -> str:
    api_id = agw.create_api(
        Name=ctx.unique_name(f"sim2real-cors-{protocol.lower()}-"),
        ProtocolType=protocol,
        Description="before",
        Tags=_LABELS,
        **extra,
    )["ApiId"]
    ctx.on_cleanup(_teardown(lambda: agw.delete_api(ApiId=api_id), "NotFoundException"))
    return api_id


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateApi stores a CorsConfiguration on an HTTP API but refuses the same one on a WebSocket
    API, leaving the WebSocket API's other fields unchanged; the update without it then applies.
    """
    agw = ctx.client("apigatewayv2")
    http_id = _api(ctx, agw, "HTTP")
    ws_id = _api(ctx, agw, "WEBSOCKET", RouteSelectionExpression="$request.body.op")

    # Positive control: the identical CORS settings are accepted by an HTTP API.
    agw.update_api(ApiId=http_id, CorsConfiguration=_CORS)
    stored = agw.get_api(ApiId=http_id).get("CorsConfiguration")
    assert stored == _CORS, f"the HTTP API stored CorsConfiguration {stored!r}, expected {_CORS!r}"

    got = _refusal(
        lambda: agw.update_api(ApiId=ws_id, CorsConfiguration=_CORS, Description="after")
    )
    want = ("BadRequestException", "Cors is not supported for WEBSOCKET protocolType ")
    assert got == want, f"CORS on a WebSocket API answered {got!r}, expected {want!r}"

    ws = agw.get_api(ApiId=ws_id)
    assert "CorsConfiguration" not in ws, (
        f"the refused update left a CorsConfiguration on the WebSocket API: {ws['CorsConfiguration']!r}"
    )
    assert ws.get("Description") == "before", (
        f"the refused update changed the Description to {ws.get('Description')!r}"
    )

    agw.update_api(ApiId=ws_id, Description="after")
    ws = agw.get_api(ApiId=ws_id)
    assert ws.get("Description") == "after", (
        f"the same update without CORS left Description {ws.get('Description')!r}, expected 'after'"
    )
    assert ws.get("ProtocolType") == "WEBSOCKET", f"ProtocolType became {ws.get('ProtocolType')!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
