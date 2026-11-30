"""graphql-ws-start-of-undefined-subscription-field-rejected."""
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

CHECK = "graphql-ws-start-of-undefined-subscription-field-rejected"
GROUP = "graphql-realtime"
SERVICES = ["appsync"]

_SCHEMA = """
type Reading { sensor: ID! value: Int }
type Query { reading(sensor: ID!): Reading }
type Mutation { record(sensor: ID!, value: Int!): Reading }
type Subscription { onRecord: Reading @aws_subscribe(mutations: ["record"]) }
"""

_ECHO = """
export function request(ctx) { return { payload: ctx.args }; }
export function response(ctx) { return ctx.result; }
"""

_UNDEFINED_FIELD = "onErase"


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


def _tls(verify):
    if verify is False:
        return ssl._create_unverified_context()
    if isinstance(verify, str):
        return ssl.create_default_context(cafile=verify)
    return ssl.create_default_context()


def _sslopt(verify) -> dict:
    if verify is False:
        return {"cert_reqs": ssl.CERT_NONE}
    if isinstance(verify, str):
        return {"ca_certs": verify}
    return {}


def _left(ctx, cap: float) -> float:
    """A wait bounded by the check's remaining budget, never below a small floor."""
    left = ctx.time_left()
    if left is None:
        return cap
    return max(5.0, min(cap, left - 30.0))


def _next_frame(sock, deadline: float):
    """The next non-keep-alive frame as a dict, or None once ``deadline`` passes."""
    import websocket

    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return None
        sock.settimeout(remaining)
        try:
            raw = sock.recv()
        except websocket.WebSocketTimeoutException:
            return None
        frame = json.loads(raw)
        if frame.get("type") != "ka":
            return frame


def _await(sock, match, budget_s: float, seen: list) -> dict:
    """The first frame ``match`` accepts; every frame read on the way is kept in ``seen``."""
    deadline = time.monotonic() + budget_s
    while True:
        frame = _next_frame(sock, deadline)
        if frame is None:
            raise AssertionError(f"no matching frame within {budget_s:.0f}s; frames read: {seen!r}")
        seen.append(frame)
        if match(frame):
            return frame


def _build_api(ctx, appsync) -> tuple[dict, str]:
    """An API-key GraphQL API whose record mutation echoes its arguments; ``(uris, key)``."""
    labels = {"sim2real": CHECK}
    api = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-gqlws-"), authenticationType="API_KEY", tags=labels,
    )["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_teardown(lambda: appsync.delete_graphql_api(apiId=api_id), "NotFoundException"))

    key = appsync.create_api_key(apiId=api_id, description="sim2real realtime key")["apiKey"]["id"]
    ctx.on_cleanup(_teardown(
        lambda: appsync.delete_api_key(apiId=api_id, id=key), "NotFoundException"
    ))

    appsync.start_schema_creation(apiId=api_id, definition=_SCHEMA.encode())
    deadline = time.monotonic() + _left(ctx, 120)
    while True:
        status = appsync.get_schema_creation_status(apiId=api_id)
        if status["status"] in {"SUCCESS", "FAILED", "NOT_APPLICABLE"}:
            break
        assert time.monotonic() < deadline, f"schema creation still {status!r}"
        time.sleep(2)
    assert status["status"] == "SUCCESS", f"schema creation ended {status!r}"

    source = "passthrough"
    appsync.create_data_source(apiId=api_id, name=source, type="NONE")
    ctx.on_cleanup(_teardown(
        lambda: appsync.delete_data_source(apiId=api_id, name=source), "NotFoundException"
    ))
    appsync.create_resolver(
        apiId=api_id, typeName="Mutation", fieldName="record", dataSourceName=source,
        runtime={"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"}, code=_ECHO,
    )
    ctx.on_cleanup(_teardown(
        lambda: appsync.delete_resolver(apiId=api_id, typeName="Mutation", fieldName="record"),
        "NotFoundException",
    ))
    return api["uris"], key


def _open(ctx, uris: dict, host: str, key: str, seen: list):
    """A graphql-ws connection that answered connection_ack; a just-created API's realtime
    host may reset the connection or answer an error until it has loaded the API."""
    import websocket

    header = base64.b64encode(json.dumps({"host": host, "x-api-key": key}).encode()).decode()
    query = urllib.parse.urlencode({"header": header, "payload": "e30="})
    url = f"{ctx.endpoint_url(uris['REALTIME'], websocket=True)}?{query}"
    last = None
    for attempt in range(8):
        sock = None
        try:
            sock = websocket.create_connection(
                url, subprotocols=["graphql-ws"], sslopt=_sslopt(ctx.http_verify), timeout=30,
            )
            sock.send(json.dumps({"type": "connection_init"}))
            answer = _await(
                sock, lambda f: f.get("type") in {"connection_ack", "connection_error", "error"},
                _left(ctx, 30), seen,
            )
        except (OSError, websocket.WebSocketException) as exc:
            last = repr(exc)
            if sock is not None:
                sock.close()
        else:
            if answer["type"] == "connection_ack":
                return sock
            sock.close()
            last = answer
        if ctx.time_left() is not None and ctx.time_left() < 90:
            break
        time.sleep(min(2 ** attempt, 8))
    raise AssertionError(f"the realtime endpoint never acknowledged a connection: {last!r}")


def _start(sock, sub_id: str, document: str, auth: dict) -> None:
    sock.send(json.dumps({
        "id": sub_id, "type": "start",
        "payload": {
            "data": json.dumps({"query": document, "variables": {}}),
            "extensions": {"authorization": auth},
        },
    }))


def _mutate(ctx, graphql_url: str, key: str, sensor: str, value: int) -> dict:
    body = json.dumps({
        "query": "mutation($s: ID!, $v: Int!) { record(sensor: $s, value: $v) { sensor value } }",
        "variables": {"s": sensor, "v": value},
    }).encode()
    req = urllib.request.Request(
        graphql_url, data=body, method="POST",
        headers={"content-type": "application/json", "x-api-key": key},
    )
    with urllib.request.urlopen(req, timeout=30, context=_tls(ctx.http_verify)) as resp:
        return json.loads(resp.read())


@tags("axis:rejection", "cap:c6", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A start naming a subscription field the schema lacks is answered by an error carrying its
    id and a validation error, registers nothing, and leaves a valid subscription delivering.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/real-time-websocket-client.html
    """
    missing = [m for m in ("websocket",) if importlib.util.find_spec(m) is None]
    if missing:
        raise RequiredToolMissing(missing, "module")

    appsync = ctx.client("appsync")
    uris, key = _build_api(ctx, appsync)
    assert {"GRAPHQL", "REALTIME"} <= set(uris), f"the API published uris {sorted(uris)!r}"
    graphql_url = ctx.endpoint_url(uris["GRAPHQL"])
    host = urllib.parse.urlsplit(uris["GRAPHQL"]).hostname
    auth = {"x-api-key": key, "host": host}

    seen: list = []
    sock = _open(ctx, uris, host, key, seen)
    ctx.on_cleanup(sock.close)

    good = ctx.unique_name("valid")
    _start(sock, good, "subscription { onRecord { sensor value } }", auth)
    ack = _await(sock, lambda f: f.get("id") == good, _left(ctx, 30), seen)
    assert ack == {"type": "start_ack", "id": good}, f"the valid start was answered {ack!r}"

    bad = ctx.unique_name("undefined")
    _start(sock, bad, f"subscription {{ {_UNDEFINED_FIELD} {{ sensor }} }}", auth)
    refusal = _await(sock, lambda f: f.get("id") == bad, _left(ctx, 30), seen)
    assert refusal.get("type") == "error", f"the undefined-field start was answered {refusal!r}"
    errors = refusal.get("payload", {}).get("errors")
    expected = [{
        "message": f"Validation error of type FieldUndefined: Field '{_UNDEFINED_FIELD}' in type "
                   f"'Subscription' is undefined @ '{_UNDEFINED_FIELD}'",
    }]
    assert errors == expected, f"the error carried {errors!r}, expected {expected!r}"

    started = time.monotonic()
    result = _mutate(ctx, graphql_url, key, "probe-1", 7)
    assert result == {"data": {"record": {"sensor": "probe-1", "value": 7}}}, (
        f"the record mutation answered {result!r}"
    )
    tail: list = []
    delivered = _await(sock, lambda f: f.get("type") == "data", _left(ctx, 30), tail)
    latency = time.monotonic() - started
    assert delivered.get("id") == good, f"the mutation was delivered as {delivered!r}"
    assert delivered.get("payload") == {"data": {"onRecord": {"sensor": "probe-1", "value": 7}}}, (
        f"the valid subscription received {delivered!r}"
    )

    window = max(10.0, 3 * latency)
    deadline = time.monotonic() + min(window, _left(ctx, window))
    while (frame := _next_frame(sock, deadline)) is not None:
        tail.append(frame)
    stray = [f for f in tail if f.get("id") == bad]
    assert stray == [], f"the refused start's id still received frames: {stray!r}"
    sock.close()


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
