"""update-function-multiline-request-template-accepted-and-served."""
from __future__ import annotations

import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-function-multiline-request-template-accepted-and-served"
GROUP = "function-templates"
SERVICES = ["appsync"]

_SDL = "type Query {\n  greeting: String\n}\n"
_FIRST_REQUEST = '{"version": "2018-05-29", "payload": "first"}'
_SECOND_REQUEST = (
    "#set($word = \"second\")\r\n"
    "{\n"
    "  \"version\": \"2018-05-29\",\n"
    "  \"payload\": \"$word\"\n"
    "}\n"
)
_RESPONSE = "$util.toJson($ctx.result)"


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


def _await_schema(appsync, api_id: str) -> None:
    appsync.start_schema_creation(apiId=api_id, definition=_SDL.encode())
    deadline = time.monotonic() + 120
    while True:
        state = appsync.get_schema_creation_status(apiId=api_id)["status"]
        if state in ("SUCCESS", "ACTIVE"):
            return
        assert state != "FAILED", "schema creation ended FAILED"
        assert time.monotonic() < deadline, f"schema still {state!r} after 120 s"
        time.sleep(2)


def _greeting_until(ctx, url: str, key: str, want: str) -> dict:
    """POST ``{ greeting }`` until it answers ``want``; raises with the last answer otherwise."""
    deadline = time.monotonic() + 90
    while True:
        resp = requests.post(
            url,
            json={"query": "query { greeting }"},
            headers={"x-api-key": key, "Content-Type": "application/json"},
            verify=ctx.http_verify,
            timeout=30,
        )
        body = resp.json()
        if resp.status_code == 200 and body.get("data") == {"greeting": want}:
            return body
        assert time.monotonic() < deadline, (
            f"greeting never became {want!r}; last answer {resp.status_code} {body!r}"
        )
        time.sleep(3)


@tags(
    "axis:happy-path",
    "cap:c3",
    "concern:representation",
    "concern:data-plane",
    "plane:control",
    "plane:data",
    "dp:endpoint",
)
def run(ctx) -> None:
    """UpdateFunction accepts a request mapping template spanning several lines (LF and CRLF),
    stores it byte for byte, and the pipeline then serves what the new template produces.
    """
    appsync = ctx.client("appsync")
    api = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-fntpl-"),
        authenticationType="API_KEY",
        tags={"sim2real": CHECK},
    )["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_teardown(lambda: appsync.delete_graphql_api(apiId=api_id), "NotFoundException"))
    _await_schema(appsync, api_id)

    appsync.create_data_source(apiId=api_id, name="echo", type="NONE")
    ctx.on_cleanup(
        _teardown(lambda: appsync.delete_data_source(apiId=api_id, name="echo"), "NotFoundException")
    )
    fn = appsync.create_function(
        apiId=api_id, name="emit", dataSourceName="echo", functionVersion="2018-05-29",
        requestMappingTemplate=_FIRST_REQUEST, responseMappingTemplate=_RESPONSE,
    )["functionConfiguration"]
    fn_id = fn["functionId"]
    ctx.on_cleanup(
        _teardown(lambda: appsync.delete_function(apiId=api_id, functionId=fn_id), "NotFoundException")
    )
    appsync.create_resolver(
        apiId=api_id, typeName="Query", fieldName="greeting", kind="PIPELINE",
        pipelineConfig={"functions": [fn_id]},
        requestMappingTemplate="{}", responseMappingTemplate="$util.toJson($ctx.prev.result)",
    )
    ctx.on_cleanup(
        _teardown(
            lambda: appsync.delete_resolver(apiId=api_id, typeName="Query", fieldName="greeting"),
            "NotFoundException",
        )
    )

    key_id = appsync.create_api_key(apiId=api_id, description="sim2real template probe")["apiKey"]["id"]
    ctx.on_cleanup(
        _teardown(lambda: appsync.delete_api_key(apiId=api_id, id=key_id), "NotFoundException")
    )
    url = ctx.endpoint_url(api["uris"]["GRAPHQL"])
    _greeting_until(ctx, url, key_id, "first")

    updated = appsync.update_function(
        apiId=api_id, functionId=fn_id, name="emit", dataSourceName="echo",
        functionVersion="2018-05-29",
        requestMappingTemplate=_SECOND_REQUEST, responseMappingTemplate=_RESPONSE,
    )["functionConfiguration"]
    assert updated["functionId"] == fn_id, "UpdateFunction answered for a different function"

    stored = appsync.get_function(apiId=api_id, functionId=fn_id)["functionConfiguration"]
    assert stored["requestMappingTemplate"] == _SECOND_REQUEST, (
        f"stored template differs: {stored['requestMappingTemplate']!r}"
    )
    assert stored["responseMappingTemplate"] == _RESPONSE, (
        f"response template changed to {stored['responseMappingTemplate']!r}"
    )

    body = _greeting_until(ctx, url, key_id, "second")
    assert "errors" not in body, f"the updated pipeline reported errors: {body!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
