"""event-ws-client-normal-close-answered-with-close-1000."""
from __future__ import annotations

import base64
import importlib.util
import json
import ssl
import struct
import time

from botocore.exceptions import ClientError

from fidelity_tests_runner import RequiredToolMissing

from behavioral_harness import tags

CHECK = "event-ws-client-normal-close-answered-with-close-1000"
GROUP = "event-api-realtime"
SERVICES = ["appsync"]

_KEY_AUTH = [{"authType": "API_KEY"}]
_OPCODE_TEXT = 0x1
_OPCODE_CLOSE = 0x8
_NORMAL_CLOSURE = 1000


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _budget(ctx, ceiling: float) -> float:
    """Seconds to wait: at most ``ceiling``, inside the check's remaining time, at least 10."""
    left = ctx.time_left()
    if left is None:
        return ceiling
    return max(10.0, min(ceiling, left - 60.0))


def _sslopt(ctx) -> dict:
    verify = ctx.http_verify
    if verify is False:
        return {"cert_reqs": ssl.CERT_NONE, "check_hostname": False}
    if isinstance(verify, str):
        return {"ca_certs": verify}
    return {}


def _auth_subprotocol(auth: dict) -> str:
    """``header-`` plus the authorization object in unpadded base64url."""
    raw = json.dumps(auth).encode("utf-8")
    return "header-" + base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _acked_connection(ctx, url: str, auth: dict):
    """A connection that got ``connection_ack``; a fresh API key can refuse the first attempts."""
    import websocket

    deadline = time.monotonic() + _budget(ctx, 90.0)
    observed = None
    for _ in range(10):
        try:
            ws = websocket.create_connection(
                url,
                subprotocols=["aws-appsync-event-ws", _auth_subprotocol(auth)],
                timeout=15,
                sslopt=_sslopt(ctx),
            )
        except (websocket.WebSocketException, OSError) as exc:
            observed = repr(exc)
        else:
            try:
                ws.send(json.dumps({"type": "connection_init"}))
                end = time.monotonic() + 10.0
                while time.monotonic() < end:
                    message = json.loads(ws.recv() or "{}")
                    if message.get("type") == "connection_ack":
                        return ws, message
                    observed = message
            except (websocket.WebSocketException, OSError, ValueError) as exc:
                observed = repr(exc)
            ws.close()
        if time.monotonic() > deadline:
            break
        time.sleep(2)
    raise AssertionError(f"the realtime endpoint never sent connection_ack; last: {observed!r}")


def _frames_until_close(ws, budget_s: float) -> tuple[object | None, list]:
    """Frames the server sends up to and including its Close frame, read as raw frames."""
    import websocket

    before: list = []
    deadline = time.monotonic() + budget_s
    while time.monotonic() < deadline:
        ws.sock.settimeout(max(0.5, deadline - time.monotonic()))
        try:
            frame = ws.recv_frame()
        except websocket.WebSocketTimeoutException:
            break
        if frame.opcode == _OPCODE_CLOSE:
            return frame, before
        before.append((frame.opcode, bytes(frame.data)))
    return None, before


@tags("axis:happy-path", "cap:c6", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A client Close with code 1000 on an acknowledged Event API connection with no subscriptions
    is answered by the server's own Close frame echoing 1000 with an empty reason, and nothing but
    keep-alives precedes it.

    Reference: https://docs.aws.amazon.com/appsync/latest/eventapi/event-api-websocket-protocol.html
    Reference: https://www.rfc-editor.org/rfc/rfc6455#section-5.5.1
    """
    if importlib.util.find_spec("websocket") is None:
        raise RequiredToolMissing(["websocket"], "module")

    appsync = ctx.client("appsync")
    api = appsync.create_api(
        name=ctx.unique_name("evclose-"),
        eventConfig={
            "authProviders": _KEY_AUTH,
            "connectionAuthModes": _KEY_AUTH,
            "defaultPublishAuthModes": _KEY_AUTH,
            "defaultSubscribeAuthModes": _KEY_AUTH,
        },
        tags={"check": CHECK},
    )["api"]
    api_id = api["apiId"]
    ctx.on_cleanup(_teardown(lambda a=api_id: appsync.delete_api(apiId=a), "NotFoundException"))
    assert api_id.isalnum() and len(api_id) == 26, f"apiId is not 26 alphanumerics: {api_id!r}"

    key = appsync.create_api_key(apiId=api_id, description="close key")["apiKey"]["id"]
    ctx.on_cleanup(_teardown(lambda a=api_id, k=key: appsync.delete_api_key(apiId=a, id=k),
                             "NotFoundException"))
    assert key.startswith("da2-") and len(key) == 30, f"API key id has no da2- shape: {key!r}"

    auth = {"host": api["dns"]["HTTP"], "x-api-key": key}
    url = ctx.endpoint_url(api["dns"]["REALTIME"], websocket=True) + "/event/realtime"

    ws, ack = _acked_connection(ctx, url, auth)
    try:
        timeout_ms = ack.get("connectionTimeoutMs")
        assert isinstance(timeout_ms, int) and timeout_ms > 0, f"connection_ack was {ack!r}"

        ws.send_close(status=_NORMAL_CLOSURE, reason=b"")
        close, before = _frames_until_close(ws, _budget(ctx, 30.0))
        assert close is not None, (
            f"no Close frame answered the client's Close 1000; frames seen: {before!r}"
        )
        others = [(op, data) for op, data in before
                  if not (op == _OPCODE_TEXT and json.loads(data or b"{}") == {"type": "ka"})]
        assert others == [], f"frames other than keep-alives preceded the Close: {others!r}"

        payload = bytes(close.data)
        assert len(payload) >= 2, f"the server's Close frame carried no status code: {payload!r}"
        code = struct.unpack("!H", payload[:2])[0]
        reason = payload[2:].decode("utf-8")
        assert (code, reason) == (_NORMAL_CLOSURE, ""), (
            f"the server's Close carried code {code!r} and reason {reason!r}, expected (1000, '')"
        )
    finally:
        ws.shutdown()


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
