"""graphql-multi-operation-document-without-operation-name-rejected."""
from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "graphql-multi-operation-document-without-operation-name-rejected"
GROUP = "graphql-request"
SERVICES = ["appsync"]

_SCHEMA = "type Query { pick(label: String!): String }\nschema { query: Query }\n"
_ECHO_JS = (
    "export function request(ctx) {\n  return { payload: ctx.args.label };\n}\n\n"
    "export function response(ctx) {\n  return ctx.result;\n}\n"
)
_DOCUMENT = 'query First { pick(label: "one") }\nquery Second { pick(label: "two") }\n'


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _post(ctx, url: str, key: str, payload: dict) -> tuple[int, dict]:
    """POST one GraphQL request body to the API's published URL with its API key."""
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        ctx.endpoint_url(url), data=data, method="POST",
        headers={"Content-Type": "application/json", "x-api-key": key},
    )
    try:
        with urllib.request.urlopen(req, timeout=30, context=_tls(ctx)) as resp:
            return resp.status, json.loads(resp.read() or b"{}")
    except urllib.error.HTTPError as exc:
        raw = exc.read()
        try:
            return exc.code, json.loads(raw or b"{}")
        except ValueError:
            return exc.code, {"unparsed": raw.decode("utf-8", "replace")[:300]}


def _tls(ctx) -> ssl.SSLContext:
    """An SSL context honouring ``ctx.http_verify`` (a bool or a trust bundle path)."""
    verify = ctx.http_verify
    if verify is False:
        unverified = ssl.create_default_context()
        unverified.check_hostname = False
        unverified.verify_mode = ssl.CERT_NONE
        return unverified
    if isinstance(verify, str):
        return ssl.create_default_context(cafile=verify)
    return ssl.create_default_context()


def _wait_schema(appsync, api_id: str, budget_s: float) -> None:
    deadline = time.monotonic() + budget_s
    while True:
        state = appsync.get_schema_creation_status(apiId=api_id)
        if state["status"] == "SUCCESS":
            return
        assert state["status"] != "FAILED", f"schema creation failed: {state.get('details')!r}"
        assert time.monotonic() < deadline, f"schema still {state['status']!r} after {budget_s}s"
        time.sleep(2)


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A document holding two named queries runs only the one operationName selects; without an
    operationName, or with one the document does not define, the request is refused unexecuted.
    """
    appsync = ctx.client("appsync")
    api = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-behav-opname-"), authenticationType="API_KEY",
        tags={"sim2real": CHECK},
    )["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_teardown(lambda: appsync.delete_graphql_api(apiId=api_id),
                             "NotFoundException"))
    key = appsync.create_api_key(apiId=api_id)["apiKey"]["id"]
    ctx.on_cleanup(_teardown(lambda: appsync.delete_api_key(apiId=api_id, id=key),
                             "NotFoundException"))

    appsync.start_schema_creation(apiId=api_id, definition=_SCHEMA.encode("utf-8"))
    _wait_schema(appsync, api_id, min(120.0, ctx.time_left() / 3))
    appsync.create_data_source(apiId=api_id, name="echo", type="NONE")
    ctx.on_cleanup(_teardown(lambda: appsync.delete_data_source(apiId=api_id, name="echo"),
                             "NotFoundException"))
    appsync.create_resolver(
        apiId=api_id, typeName="Query", fieldName="pick", dataSourceName="echo",
        runtime={"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"}, code=_ECHO_JS,
    )
    ctx.on_cleanup(_teardown(
        lambda: appsync.delete_resolver(apiId=api_id, typeName="Query", fieldName="pick"),
        "NotFoundException",
    ))
    url = api["uris"]["GRAPHQL"]

    # The positive control: the named operation runs once the new API serves its resolver.
    deadline = time.monotonic() + min(120.0, ctx.time_left() / 3)
    while True:
        status, body = _post(ctx, url, key, {"query": _DOCUMENT, "operationName": "Second"})
        if status == 200 and body.get("data") == {"pick": "two"}:
            break
        assert time.monotonic() < deadline, (
            f"selecting Second answered {status} {json.dumps(body)[:300]}"
        )
        time.sleep(2)
    assert "errors" not in body, f"the selected operation also reported {body['errors']!r}"

    status, body = _post(ctx, url, key, {"query": _DOCUMENT, "operationName": "First"})
    assert (status, body) == (200, {"data": {"pick": "one"}}), (
        f"selecting First answered {status} {json.dumps(body)[:300]}"
    )

    status, body = _post(ctx, url, key, {"query": _DOCUMENT})
    assert (status, body) == (400, {"errors": [{
        "errorType": "BadRequestException", "message": "Missing operation name.",
    }]}), f"no operationName answered {status} {json.dumps(body)[:400]}"

    undefined = "Third"
    status, body = _post(ctx, url, key, {"query": _DOCUMENT, "operationName": undefined})
    assert (status, body) == (400, {"errors": [{
        "errorType": "BadRequestException",
        "message": f"No operation matches the provided operation name {undefined}.",
    }]}), f"an undefined operationName answered {status} {json.dumps(body)[:400]}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
