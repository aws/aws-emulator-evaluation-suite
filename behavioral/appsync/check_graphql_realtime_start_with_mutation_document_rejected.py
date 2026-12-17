"""graphql-realtime-start-with-mutation-document-rejected."""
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

CHECK = "graphql-realtime-start-with-mutation-document-rejected"
GROUP = "graphql-realtime"
SERVICES = ["appsync"]

_TYPES = """
type Parcel { tracking: ID! depot: String }
type Query { parcel(tracking: ID!): Parcel }
type Mutation { scan(tracking: ID!, depot: String!): Parcel }
type Subscription { onScan: Parcel @aws_subscribe(mutations: ["scan"]) }
"""

_RETURN_ARGS = """
export function request(ctx) { return { payload: ctx.args }; }
export function response(ctx) { return ctx.result; }
"""

_SCAN = "mutation Scan($t: ID!, $d: String!) { scan(tracking: $t, depot: $d) { tracking depot } }"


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


def _cap(ctx, seconds: float) -> float:
    left = ctx.time_left()
    return seconds if left is None else max(5.0, min(seconds, left - 45.0))


def _wss_tls(verify) -> dict:
    if verify is False:
        return {"cert_reqs": ssl.CERT_NONE, "check_hostname": False}
    return {"ca_certs": verify} if isinstance(verify, str) else {}


def _https_tls(verify):
    if verify is False:
        unverified = ssl.create_default_context()
        unverified.check_hostname = False
        unverified.verify_mode = ssl.CERT_NONE
        return unverified
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _frames(sock, seconds: float, stop=None) -> tuple[list, dict | None]:
    """Frames read for up to ``seconds``, keep-alives dropped; returns early on one ``stop`` takes."""
    import websocket

    end = time.monotonic() + seconds
    read: list = []
    while (remaining := end - time.monotonic()) > 0:
        sock.settimeout(remaining)
        try:
            frame = json.loads(sock.recv())
        except websocket.WebSocketTimeoutException:
            break
        if frame.get("type") == "ka":
            continue
        read.append(frame)
        if stop is not None and stop(frame):
            return read, frame
    return read, None


def _reply(sock, ctx, op_id: str) -> dict:
    read, hit = _frames(sock, _cap(ctx, 30.0), lambda f: f.get("id") == op_id)
    assert hit is not None, f"nothing answered operation {op_id!r}; frames {read!r}"
    return hit


def _provision(ctx, appsync) -> tuple[dict, str]:
    """An API-key GraphQL API whose scan mutation returns the arguments it was called with."""
    api = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-mutstart-"), authenticationType="API_KEY",
        tags={"sim2real": CHECK},
    )["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_teardown(lambda: appsync.delete_graphql_api(apiId=api_id), "NotFoundException"))

    key = appsync.create_api_key(apiId=api_id, description="sim2real parcel key")["apiKey"]["id"]
    ctx.on_cleanup(_teardown(lambda: appsync.delete_api_key(apiId=api_id, id=key),
                             "NotFoundException"))

    appsync.start_schema_creation(apiId=api_id, definition=_TYPES.encode("utf-8"))
    give_up = time.monotonic() + _cap(ctx, 120.0)
    while (status := appsync.get_schema_creation_status(apiId=api_id))["status"] == "PROCESSING":
        assert time.monotonic() < give_up, f"the parcel schema is still {status!r}"
        time.sleep(2)
    assert status["status"] == "SUCCESS", f"the parcel schema ended {status!r}"

    appsync.create_data_source(apiId=api_id, name="args_only", type="NONE")
    ctx.on_cleanup(_teardown(lambda: appsync.delete_data_source(apiId=api_id, name="args_only"),
                             "NotFoundException"))
    appsync.create_resolver(
        apiId=api_id, typeName="Mutation", fieldName="scan", dataSourceName="args_only",
        runtime={"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"}, code=_RETURN_ARGS,
    )
    ctx.on_cleanup(_teardown(
        lambda: appsync.delete_resolver(apiId=api_id, typeName="Mutation", fieldName="scan"),
        "NotFoundException",
    ))
    return api["uris"], key


def _dial(ctx, realtime_uri: str, auth: dict):
    """A socket past connection_ack; a just-created API's realtime host may refuse a few times."""
    import websocket

    query = urllib.parse.urlencode({
        "header": base64.b64encode(json.dumps(auth).encode("utf-8")).decode("ascii"),
        "payload": base64.b64encode(b"{}").decode("ascii"),
    })
    address = f"{ctx.endpoint_url(realtime_uri, websocket=True)}?{query}"
    why = None
    for attempt in range(7):
        try:
            sock = websocket.create_connection(address, subprotocols=["graphql-ws"],
                                               sslopt=_wss_tls(ctx.http_verify), timeout=30)
        except (OSError, websocket.WebSocketException) as exc:
            why = repr(exc)
        else:
            sock.send(json.dumps({"type": "connection_init"}))
            read, ack = _frames(sock, _cap(ctx, 30.0),
                                lambda f: f.get("type") in {"connection_ack", "connection_error"})
            if ack is not None and ack["type"] == "connection_ack":
                return sock
            why = read
            sock.close()
        time.sleep(min(2 ** attempt, 10))
    raise AssertionError(f"the realtime endpoint never sent connection_ack: {why!r}")


def _start(sock, op_id: str, document: str, variables: dict, auth: dict) -> None:
    sock.send(json.dumps({
        "type": "start", "id": op_id,
        "payload": {"data": json.dumps({"query": document, "variables": variables}),
                    "extensions": {"authorization": auth}},
    }))


def _post_scan(ctx, url: str, key: str, tracking: str, depot: str) -> dict:
    body = json.dumps({"query": _SCAN, "variables": {"t": tracking, "d": depot}}).encode("utf-8")
    request = urllib.request.Request(url, data=body, method="POST",
                                     headers={"content-type": "application/json", "x-api-key": key})
    with urllib.request.urlopen(request, timeout=30, context=_https_tls(ctx.http_verify)) as resp:
        return json.loads(resp.read())


@tags("axis:rejection", "cap:c6", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A start whose document is a mutation, not a subscription, is refused with an error naming
    its id; the mutation is never run, so a live subscriber sees no event from it.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/real-time-websocket-client.html
    """
    if importlib.util.find_spec("websocket") is None:
        raise RequiredToolMissing(["websocket"], "module")

    appsync = ctx.client("appsync")
    uris, key = _provision(ctx, appsync)
    assert {"GRAPHQL", "REALTIME"} <= set(uris), f"the API published uris {sorted(uris)!r}"
    graphql = ctx.endpoint_url(uris["GRAPHQL"])
    auth = {"host": urllib.parse.urlsplit(uris["GRAPHQL"]).hostname, "x-api-key": key}

    sock = _dial(ctx, uris["REALTIME"], auth)
    ctx.on_cleanup(sock.close)

    _start(sock, "depot-feed", "subscription Feed { onScan { tracking depot } }", {}, auth)
    acked = _reply(sock, ctx, "depot-feed")
    assert acked == {"type": "start_ack", "id": "depot-feed"}, f"the feed start was answered {acked!r}"

    began = time.monotonic()
    posted = _post_scan(ctx, graphql, key, "pk-001", "north")
    assert posted == {"data": {"scan": {"tracking": "pk-001", "depot": "north"}}}, (
        f"the scan over HTTPS answered {posted!r}"
    )
    read, fed = _frames(sock, _cap(ctx, 30.0), lambda f: f.get("type") == "data")
    latency = time.monotonic() - began
    assert fed == {"type": "data", "id": "depot-feed",
                   "payload": {"data": {"onScan": {"tracking": "pk-001", "depot": "north"}}}}, (
        f"the feed received {fed!r}; frames {read!r}"
    )

    _start(sock, "scan-over-ws", _SCAN, {"t": "pk-002", "d": "south"}, auth)
    refused = _reply(sock, ctx, "scan-over-ws")
    expected = {"type": "error", "id": "scan-over-ws", "payload": {"errors": [{
        "errorType": "UnsupportedOperation",
        "message": "mutation not supported through the realtime channel",
    }]}}
    assert refused == expected, f"the mutation start was answered {refused!r}, expected {expected!r}"

    later, _ = _frames(sock, _cap(ctx, max(10.0, 3 * latency)))
    assert later == [], f"frames after the refused start: {later!r}"
    sock.close()


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
