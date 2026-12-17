"""event-ws-client-close-reserved-code-1005-rejected."""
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

CHECK = "event-ws-client-close-reserved-code-1005-rejected"
GROUP = "event-api-realtime"
SERVICES = ["appsync"]

_KEY_AUTH = [{"authType": "API_KEY"}]
_OPCODE_TEXT = 0x1
_OPCODE_CLOSE = 0x8
_NORMAL_CLOSURE = 1000
_NO_STATUS_RECEIVED = 1005
_PROTOCOL_ERROR = 1002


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


def _close_answer(ws, status: int, budget_s: float) -> tuple[int | None, str, list]:
    """Send a Close with ``status``; return the server's Close code and reason and the frames,
    keep-alives dropped, that came before it."""
    import websocket

    ws.send_close(status=status, reason=b"")
    before: list = []
    deadline = time.monotonic() + budget_s
    while time.monotonic() < deadline:
        ws.sock.settimeout(max(0.5, deadline - time.monotonic()))
        try:
            frame = ws.recv_frame()
        except websocket.WebSocketTimeoutException:
            break
        data = bytes(frame.data)
        if frame.opcode == _OPCODE_CLOSE:
            assert len(data) >= 2, f"the server's Close frame carried no status code: {data!r}"
            return struct.unpack("!H", data[:2])[0], data[2:].decode("utf-8"), before
        if not (frame.opcode == _OPCODE_TEXT and json.loads(data or b"{}") == {"type": "ka"}):
            before.append((frame.opcode, data))
    raise AssertionError(f"no Close frame answered a client Close {status}; frames: {before!r}")


@tags("axis:rejection", "cap:c6", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A client Close carrying 1005, a code RFC 6455 keeps off the wire, is refused with the
    server's Close 1002 'invalid close code'; a Close 1000 on a twin connection is echoed as 1000.

    Reference: https://docs.aws.amazon.com/appsync/latest/eventapi/event-api-websocket-protocol.html
    Reference: https://www.rfc-editor.org/rfc/rfc6455#section-7.4.1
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

    control, _ = _acked_connection(ctx, url, auth)
    try:
        answer = _close_answer(control, _NORMAL_CLOSURE, _budget(ctx, 30.0))
    finally:
        control.shutdown()
    assert answer == (_NORMAL_CLOSURE, "", []), (
        f"a client Close 1000 was answered (code, reason, frames before) {answer!r}"
    )

    reserved, _ = _acked_connection(ctx, url, auth)
    try:
        answer = _close_answer(reserved, _NO_STATUS_RECEIVED, _budget(ctx, 30.0))
    finally:
        reserved.shutdown()
    assert answer == (_PROTOCOL_ERROR, "invalid close code", []), (
        f"a client Close 1005 was answered (code, reason, frames before) {answer!r}, "
        "expected (1002, 'invalid close code', [])"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
