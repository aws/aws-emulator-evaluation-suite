"""vtl-util-base64-encode-and-decode-round-trip-utf8-argument."""
from __future__ import annotations

import base64
import json
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "vtl-util-base64-encode-and-decode-round-trip-utf8-argument"
GROUP = "data-plane"
SERVICES = ["appsync"]

_SDL = """
type Query {
  codec(plain: String!, packed: String!): String
}
"""

_REQUEST_VTL = """#set($out = {})
$util.qr($out.put("encoded", $util.base64Encode($ctx.args.plain)))
$util.qr($out.put("decoded", "$util.base64Decode($ctx.args.packed)"))
{"version": "2018-05-29", "payload": $util.toJson($out)}
"""

_RESPONSE_VTL = "$util.toJson($util.toJson($ctx.result))"

_DOCUMENT = "query Codec($plain: String!, $packed: String!) { codec(plain: $plain, packed: $packed) }"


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
    """A VTL template's $util.base64Encode encodes an argument's UTF-8 bytes with '=' padding,
    and $util.base64Decode turns base64 text back into the original multibyte string.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/utility-helpers-in-util.html
    """
    appsync = ctx.client("appsync")
    api = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-vtlb64-"),
        authenticationType="API_KEY",
        tags={"sim2real": CHECK},
    )["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_unless_gone(lambda: appsync.delete_graphql_api(apiId=api_id)))

    key = appsync.create_api_key(apiId=api_id, description="sim2real base64 caller")["apiKey"]["id"]
    ctx.on_cleanup(_unless_gone(lambda: appsync.delete_api_key(apiId=api_id, id=key)))

    appsync.start_schema_creation(apiId=api_id, definition=_SDL.encode("utf-8"))
    _schema_active(appsync, api_id)

    appsync.create_data_source(apiId=api_id, name="codec_none", type="NONE")
    ctx.on_cleanup(_unless_gone(lambda: appsync.delete_data_source(apiId=api_id, name="codec_none")))
    appsync.create_resolver(
        apiId=api_id,
        typeName="Query",
        fieldName="codec",
        dataSourceName="codec_none",
        requestMappingTemplate=_REQUEST_VTL,
        responseMappingTemplate=_RESPONSE_VTL,
    )
    ctx.on_cleanup(
        _unless_gone(lambda: appsync.delete_resolver(apiId=api_id, typeName="Query", fieldName="codec"))
    )

    # Two bytes past a multiple of three, so the encoding ends in one '=' pad character.
    plain = "Grüße ✓ ok"
    target = "Zoë → ünïcode"
    packed = base64.b64encode(target.encode("utf-8")).decode("ascii")
    answer = _send(ctx, api["uris"]["GRAPHQL"], key, {"plain": plain, "packed": packed})
    assert answer.status_code == 200, f"HTTP {answer.status_code}: {answer.text!r}"
    body = answer.json()
    assert "errors" not in body, f"the query answered errors: {body.get('errors')!r}"
    got = json.loads(body["data"]["codec"])

    expected = base64.b64encode(plain.encode("utf-8")).decode("ascii")
    assert expected.endswith("=") and not expected.endswith("=="), expected
    assert got["encoded"] == expected, (
        f"$util.base64Encode({plain!r}) gave {got['encoded']!r}, expected {expected!r}"
    )
    assert got["decoded"] == target, (
        f"$util.base64Decode({packed!r}) rendered {got['decoded']!r}, expected {target!r}"
    )
    assert sorted(got) == ["decoded", "encoded"], f"the template produced keys {sorted(got)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
