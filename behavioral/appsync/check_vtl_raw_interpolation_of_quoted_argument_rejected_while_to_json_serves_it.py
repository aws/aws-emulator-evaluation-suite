"""vtl-raw-interpolation-of-quoted-argument-rejected-while-to-json-serves-it."""
from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "vtl-raw-interpolation-of-quoted-argument-rejected-while-to-json-serves-it"
GROUP = "resolver-runtime"
SERVICES = ["appsync"]

_SDL = """
type Query {
  encoded(text: String!): String
  spliced(text: String!): String
}
schema { query: Query }
"""

_ENCODED_REQUEST = '{"version": "2018-05-29", "payload": $util.toJson($ctx.args.text)}'
# The argument is pasted between quotes as it is, so a quote inside it ends the JSON string early.
_SPLICED_REQUEST = '{"version": "2018-05-29", "payload": "$ctx.args.text"}'
_RESPONSE = "$util.toJson($ctx.result)"

_QUERY = "query Q($t: String!) { e: encoded(text: $t) s: spliced(text: $t) }"


def _ignore_missing(undo):
    """A teardown that treats NotFoundException as already gone and raises anything else."""

    def _run() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFoundException":
                raise

    return _run


def _ssl_context(ctx):
    verify = ctx.http_verify
    if verify is False:
        return ssl._create_unverified_context()
    if isinstance(verify, str):
        return ssl.create_default_context(cafile=verify)
    return ssl.create_default_context()


def _ask(ctx, url, key, query, variables):
    """POST one GraphQL request with the API key; returns (status, decoded body)."""
    body = json.dumps({"query": query, "variables": variables}).encode()
    req = urllib.request.Request(
        url, data=body, method="POST",
        headers={"Content-Type": "application/json", "x-api-key": key},
    )
    try:
        with urllib.request.urlopen(req, timeout=30, context=_ssl_context(ctx)) as resp:
            return resp.status, json.loads(resp.read().decode())
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode()
        return exc.code, json.loads(raw) if raw.strip().startswith("{") else raw


def _ask_once_key_works(ctx, url, key, query, variables):
    """Retry only while a freshly minted API key is still being refused with 401."""
    delay = 1.0
    for _ in range(10):
        status, body = _ask(ctx, url, key, query, variables)
        if status != 401:
            return status, body
        time.sleep(delay)
        delay = min(delay * 2, 8.0)
    raise AssertionError(f"the API key was still refused after 10 attempts: {body!r}")


def _schema_ready(appsync, api_id):
    deadline = time.monotonic() + 120
    while True:
        got = appsync.get_schema_creation_status(apiId=api_id)
        if got["status"] in ("SUCCESS", "ACTIVE"):
            return
        if got["status"] == "FAILED":
            raise AssertionError(f"schema creation failed: {got.get('details')!r}")
        if time.monotonic() > deadline:
            raise AssertionError(f"schema still {got['status']!r} after 120 s")
        time.sleep(2)


@tags(
    "axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
    "dp:endpoint", "plane:data",
)
def run(ctx) -> None:
    """A VTL request template that splices a quoted argument raw is refused as a mapping template
    error with a null field, while $util.toJson serves the same text exactly in the same response.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/utility-helpers-in-util.html
    """
    appsync = ctx.client("appsync")
    name = ctx.unique_name("sim2real-vtljson-")

    api = appsync.create_graphql_api(
        name=name, authenticationType="API_KEY", tags={"sim2real": CHECK}
    )["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_ignore_missing(lambda: appsync.delete_graphql_api(apiId=api_id)))

    key_id = appsync.create_api_key(apiId=api_id)["apiKey"]["id"]
    ctx.on_cleanup(_ignore_missing(lambda: appsync.delete_api_key(apiId=api_id, id=key_id)))

    appsync.start_schema_creation(apiId=api_id, definition=_SDL.encode())
    _schema_ready(appsync, api_id)

    appsync.create_data_source(apiId=api_id, name="inline", type="NONE")
    ctx.on_cleanup(_ignore_missing(lambda: appsync.delete_data_source(apiId=api_id, name="inline")))

    for field, template in (("encoded", _ENCODED_REQUEST), ("spliced", _SPLICED_REQUEST)):
        appsync.create_resolver(
            apiId=api_id, typeName="Query", fieldName=field, dataSourceName="inline",
            requestMappingTemplate=template, responseMappingTemplate=_RESPONSE,
        )
        ctx.on_cleanup(_ignore_missing(
            lambda f=field: appsync.delete_resolver(apiId=api_id, typeName="Query", fieldName=f)
        ))

    url = ctx.endpoint_url(api["uris"]["GRAPHQL"])

    # Legal neighbour: text with nothing to escape survives both templates.
    plain = "plainword"
    status, body = _ask_once_key_works(ctx, url, key_id, _QUERY, {"t": plain})
    assert status == 200, f"GraphQL POST for plain text answered {status}: {body!r}"
    assert "errors" not in body, f"plain text raised GraphQL errors: {body['errors']!r}"
    assert body["data"] == {"e": plain, "s": plain}, (
        f"plain text should come back unchanged from both fields; got {body['data']!r}"
    )

    tricky = 'say "cheese" \\ then\nnewline ✓'
    status, body = _ask(ctx, url, key_id, _QUERY, {"t": tricky})
    assert status == 200, f"GraphQL POST for quoted text answered {status}: {body!r}"
    data, errors = body.get("data"), body.get("errors")
    assert data == {"e": tricky, "s": None}, (
        f"toJson should serve the text byte for byte and the spliced field should be null; "
        f"got {data!r}"
    )
    assert errors is not None and len(errors) == 1, f"want exactly one GraphQL error, got {errors!r}"
    column = _QUERY.index("s: spliced") + 1
    got = (errors[0]["errorType"], errors[0]["message"], errors[0]["path"], errors[0]["locations"])
    want = (
        "MappingTemplate", "Unable to parse the JSON document", ["s"],
        [{"line": 1, "column": column, "sourceName": None}],
    )
    assert got == want, f"the spliced field's refusal was {got!r}, want {want!r}"

    # The same field still serves once the argument carries nothing to escape.
    status, body = _ask(ctx, url, key_id, "query Q($t: String!) { spliced(text: $t) }", {"t": plain})
    assert status == 200 and body == {"data": {"spliced": plain}}, (
        f"the spliced field should serve plain text again; got {status} {body!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
