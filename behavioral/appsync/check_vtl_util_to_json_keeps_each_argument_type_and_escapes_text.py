"""vtl-util-to-json-keeps-each-argument-type-and-escapes-text."""
from __future__ import annotations

import json
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "vtl-util-to-json-keeps-each-argument-type-and-escapes-text"
GROUP = "data-plane"
SERVICES = ["appsync"]

_SDL = """
type Query {
  serialize(count: Int!, ratio: Float!, enabled: Boolean!, note: String!, ids: [Int!]!, gap: String): String
}
"""

# The outer $util.toJson turns the inner JSON text into one JSON string literal, which is the
# String the field returns; the client parses that text to see what the inner call produced.
_REQUEST_VTL = '{"version": "2018-05-29", "payload": $util.toJson($util.toJson($ctx.args))}'
_RESPONSE_VTL = "$util.toJson($ctx.result)"

_DOCUMENT = (
    "query S($count: Int!, $ratio: Float!, $enabled: Boolean!, $note: String!, $ids: [Int!]!, "
    "$gap: String) { serialize(count: $count, ratio: $ratio, enabled: $enabled, note: $note, "
    "ids: $ids, gap: $gap) }"
)


def _unless_gone(undo):
    """Run ``undo``; AppSync answers NotFoundException once the resource is already deleted."""

    def _go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFoundException":
                raise

    return _go


def _schema_active(appsync, api_id: str, limit_s: float = 120.0) -> None:
    stop = time.monotonic() + limit_s
    while True:
        state = appsync.get_schema_creation_status(apiId=api_id)
        if state["status"] == "SUCCESS":
            return
        assert state["status"] != "FAILED", f"schema refused: {state.get('details')!r}"
        assert time.monotonic() < stop, f"schema still {state['status']!r} after {limit_s}s"
        time.sleep(2)


def _unserved(answer) -> bool:
    """A resolver just created can answer a null field with no errors until it propagates."""
    if answer.status_code != 200:
        return False
    body = answer.json()
    return "errors" not in body and all(v is None for v in (body.get("data") or {}).values())


def _send(ctx, graphql_url: str, key: str, variables: dict):
    """POST the document, retrying only while a new key (401) or resolver is still propagating."""
    for attempt in range(8):
        answer = requests.post(
            ctx.endpoint_url(graphql_url),
            json={"query": _DOCUMENT, "variables": variables},
            headers={"x-api-key": key},
            verify=ctx.http_verify,
            timeout=30,
        )
        if answer.status_code != 401 and not _unserved(answer):
            return answer
        time.sleep(min(2**attempt, 8))
    raise AssertionError(f"the field was still not served: HTTP {answer.status_code} {answer.text!r}")


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation", "dp:endpoint",
      "plane:data")
def run(ctx) -> None:
    """$util.toJson writes an Int as an integer, a Float, a Boolean, a list, an explicit null and
    a string whose quotes, backslash and control characters are escaped, so the text parses back.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/utility-helpers-in-util.html
    """
    appsync = ctx.client("appsync")
    api = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-tojson-"),
        authenticationType="API_KEY",
        tags={"sim2real": CHECK},
    )["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_unless_gone(lambda: appsync.delete_graphql_api(apiId=api_id)))

    key = appsync.create_api_key(apiId=api_id, description="sim2real toJson caller")["apiKey"]["id"]
    ctx.on_cleanup(_unless_gone(lambda: appsync.delete_api_key(apiId=api_id, id=key)))

    appsync.start_schema_creation(apiId=api_id, definition=_SDL.encode("utf-8"))
    _schema_active(appsync, api_id)

    appsync.create_data_source(apiId=api_id, name="json_none", type="NONE")
    ctx.on_cleanup(_unless_gone(lambda: appsync.delete_data_source(apiId=api_id, name="json_none")))
    appsync.create_resolver(
        apiId=api_id,
        typeName="Query",
        fieldName="serialize",
        dataSourceName="json_none",
        requestMappingTemplate=_REQUEST_VTL,
        responseMappingTemplate=_RESPONSE_VTL,
    )
    ctx.on_cleanup(
        _unless_gone(
            lambda: appsync.delete_resolver(apiId=api_id, typeName="Query", fieldName="serialize")
        )
    )

    sent = {
        "count": 7,
        "ratio": 2.5,
        "enabled": False,
        "note": 'say "hi" \\ then\nnext\tline ü',
        "ids": [3, 1, 2],
        "gap": None,
    }
    answer = _send(ctx, api["uris"]["GRAPHQL"], key, sent)
    assert answer.status_code == 200, f"HTTP {answer.status_code}: {answer.text!r}"
    body = answer.json()
    assert "errors" not in body, f"the query answered errors: {body.get('errors')!r}"
    text = body["data"]["serialize"]
    assert isinstance(text, str), f"the field returned {type(text).__name__}, not JSON text: {text!r}"
    got = json.loads(text)

    assert sorted(got) == sorted(sent), f"the serialized map has keys {sorted(got)!r}"
    assert type(got["count"]) is int and got["count"] == 7, f"Int serialized as {got['count']!r}"
    assert type(got["ratio"]) is float and got["ratio"] == 2.5, f"Float serialized as {got['ratio']!r}"
    assert got["enabled"] is False, f"Boolean serialized as {got['enabled']!r}"
    assert got["note"] == sent["note"], f"the string came back as {got['note']!r}"
    assert got["ids"] == [3, 1, 2], f"the list came back as {got['ids']!r}"
    assert got["gap"] is None, f"the explicit null came back as {got['gap']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
