"""graphql-realtime-duplicate-start-id-rejected."""
from __future__ import annotations

import base64
import importlib.util
import json
import ssl
import time
import urllib.parse
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags
from fidelity_tests_runner import RequiredToolMissing

CHECK = "graphql-realtime-duplicate-start-id-rejected"
GROUP = "graphql-realtime"
SERVICES = ["appsync"]

_SDL = """
type Ticket { code: ID! seat: Int }
type Query { ticket(code: ID!): Ticket }
type Mutation { issue(code: ID!, seat: Int!): Ticket }
type Subscription { onIssue: Ticket @aws_subscribe(mutations: ["issue"]) }
"""

_PASS_ARGS = """
export function request(ctx) { return { payload: ctx.arguments }; }
export function response(ctx) { return ctx.result; }
"""

_WATCH = "subscription Watch { onIssue { code seat } }"
_SUB_ID = "seat-watch-1"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises.

    Only the resource's own ``not_found`` codes mean it is gone.
    """

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _bounded(ctx, want_s: float) -> float:
    """``want_s`` capped by what is left of the check's own budget."""
    left = ctx.time_left()
    return want_s if left is None else max(5.0, min(want_s, left - 45.0))


class _Channel:
    """One graphql-ws connection; keep-alive frames are dropped, every other frame is logged."""

    def __init__(self, sock):
        self.sock = sock
        self.log: list = []

    def send(self, message: dict) -> None:
        self.sock.send(json.dumps(message))

    def read(self, until: float):
        import websocket

        while (wait := until - time.monotonic()) > 0:
            self.sock.settimeout(wait)
            try:
                text = self.sock.recv()
            except websocket.WebSocketTimeoutException:
                return None
            frame = json.loads(text)
            if frame.get("type") == "ka":
                continue
            self.log.append(frame)
            return frame
        return None

    def wait_for(self, accept, seconds: float) -> dict:
        until = time.monotonic() + seconds
        while (frame := self.read(until)) is not None:
            if accept(frame):
                return frame
        raise AssertionError(f"nothing matching arrived in {seconds:.0f}s; frames so far {self.log!r}")

    def collect(self, seconds: float) -> list:
        until = time.monotonic() + seconds
        got = []
        while (frame := self.read(until)) is not None:
            got.append(frame)
        return got


def _ssl_options(verify) -> dict:
    if verify is False:
        return {"cert_reqs": ssl.CERT_NONE, "check_hostname": False}
    return {"ca_certs": verify} if isinstance(verify, str) else {}


def _ssl_context(verify):
    if verify is False:
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        return context
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _make_api(ctx, appsync) -> tuple[dict, str]:
    """An API-key GraphQL API whose issue mutation returns its own arguments."""
    created = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-dupstart-"), authenticationType="API_KEY",
        tags={"sim2real": CHECK},
    )["graphqlApi"]
    api_id = created["apiId"]
    ctx.on_cleanup(_teardown(lambda: appsync.delete_graphql_api(apiId=api_id), "NotFoundException"))

    key_id = appsync.create_api_key(apiId=api_id, description="sim2real ticket key")["apiKey"]["id"]
    ctx.on_cleanup(_teardown(lambda: appsync.delete_api_key(apiId=api_id, id=key_id),
                             "NotFoundException"))

    appsync.start_schema_creation(apiId=api_id, definition=_SDL.encode("utf-8"))
    until = time.monotonic() + _bounded(ctx, 120.0)
    state = appsync.get_schema_creation_status(apiId=api_id)
    while state["status"] in {"PROCESSING", "ACTIVE", "DELETING"} and time.monotonic() < until:
        time.sleep(2)
        state = appsync.get_schema_creation_status(apiId=api_id)
    assert state["status"] == "SUCCESS", f"the ticket schema ended {state!r}"

    appsync.create_data_source(apiId=api_id, name="echo_args", type="NONE")
    ctx.on_cleanup(_teardown(lambda: appsync.delete_data_source(apiId=api_id, name="echo_args"),
                             "NotFoundException"))
    appsync.create_resolver(
        apiId=api_id, typeName="Mutation", fieldName="issue", dataSourceName="echo_args",
        runtime={"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"}, code=_PASS_ARGS,
    )
    ctx.on_cleanup(_teardown(
        lambda: appsync.delete_resolver(apiId=api_id, typeName="Mutation", fieldName="issue"),
        "NotFoundException",
    ))
    return created["uris"], key_id


def _connect(ctx, realtime: str, auth: dict) -> _Channel:
    """A connection that reached connection_ack; a fresh API's realtime host can refuse at first."""
    import websocket

    encoded = base64.b64encode(json.dumps(auth).encode("utf-8")).decode("ascii")
    target = (ctx.endpoint_url(realtime, websocket=True) + "?"
              + urllib.parse.urlencode({"header": encoded, "payload": "e30="}))
    failure = None
    for attempt in range(7):
        try:
            sock = websocket.create_connection(target, subprotocols=["graphql-ws"],
                                               sslopt=_ssl_options(ctx.http_verify), timeout=30)
        except (OSError, websocket.WebSocketException) as exc:
            failure = repr(exc)
        else:
            channel = _Channel(sock)
            channel.send({"type": "connection_init"})
            reply = channel.read(time.monotonic() + _bounded(ctx, 30.0))
            if reply is not None and reply.get("type") == "connection_ack":
                return channel
            failure = reply
            sock.close()
        time.sleep(min(2 ** attempt, 10))
    raise AssertionError(f"no connection_ack from the realtime endpoint: {failure!r}")


def _start_message(auth: dict) -> dict:
    return {
        "id": _SUB_ID, "type": "start",
        "payload": {"data": json.dumps({"query": _WATCH, "variables": {}}),
                    "extensions": {"authorization": auth}},
    }


def _issue(ctx, url: str, key: str, code: str, seat: int) -> dict:
    document = {"query": "mutation Issue($c: ID!, $s: Int!) { issue(code: $c, seat: $s) { code seat } }",
                "variables": {"c": code, "s": seat}}
    request = urllib.request.Request(url, data=json.dumps(document).encode("utf-8"), method="POST",
                                     headers={"content-type": "application/json", "x-api-key": key})
    with urllib.request.urlopen(request, timeout=30, context=_ssl_context(ctx.http_verify)) as reply:
        return json.loads(reply.read())


@tags("axis:rejection", "cap:c6", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A second start reusing a live subscription's id is refused with an error naming that id,
    and the original subscription still receives each matching mutation exactly once.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/real-time-websocket-client.html
    """
    if importlib.util.find_spec("websocket") is None:
        raise RequiredToolMissing(["websocket"], "module")

    appsync = ctx.client("appsync")
    uris, key = _make_api(ctx, appsync)
    assert {"GRAPHQL", "REALTIME"} <= set(uris), f"the API published uris {sorted(uris)!r}"
    auth = {"host": urllib.parse.urlsplit(uris["GRAPHQL"]).hostname, "x-api-key": key}

    channel = _connect(ctx, uris["REALTIME"], auth)
    ctx.on_cleanup(channel.sock.close)

    channel.send(_start_message(auth))
    first = channel.wait_for(lambda f: f.get("id") == _SUB_ID, _bounded(ctx, 30.0))
    assert first == {"type": "start_ack", "id": _SUB_ID}, f"the first start was answered {first!r}"

    channel.send(_start_message(auth))
    second = channel.wait_for(lambda f: f.get("id") == _SUB_ID, _bounded(ctx, 30.0))
    refusal = {"type": "error", "id": _SUB_ID, "payload": {"errors": [{
        "errorType": "DuplicatedOperationError",
        "message": f"Duplicated operation with id {_SUB_ID}",
    }]}}
    assert second == refusal, f"the repeated start was answered {second!r}, expected {refusal!r}"

    sent = time.monotonic()
    answer = _issue(ctx, ctx.endpoint_url(uris["GRAPHQL"]), key, "row-c", 14)
    assert answer == {"data": {"issue": {"code": "row-c", "seat": 14}}}, (
        f"the issue mutation answered {answer!r}"
    )
    data = channel.wait_for(lambda f: f.get("type") == "data", _bounded(ctx, 30.0))
    latency = time.monotonic() - sent
    assert data == {"type": "data", "id": _SUB_ID,
                    "payload": {"data": {"onIssue": {"code": "row-c", "seat": 14}}}}, (
        f"the subscription received {data!r}"
    )
    extra = channel.collect(_bounded(ctx, max(10.0, 3 * latency)))
    assert extra == [], f"frames after the single delivery: {extra!r}"

    channel.send({"type": "stop", "id": _SUB_ID})
    ended = channel.wait_for(lambda f: f.get("id") == _SUB_ID, _bounded(ctx, 30.0))
    assert ended == {"type": "complete", "id": _SUB_ID}, f"stop was answered {ended!r}"
    channel.sock.close()


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
