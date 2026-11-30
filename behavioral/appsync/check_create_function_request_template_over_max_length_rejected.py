"""create-function-request-template-over-max-length-rejected."""
from __future__ import annotations

import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-function-request-template-over-max-length-rejected"
GROUP = "functions"
SERVICES = ["appsync"]

_MAX_TEMPLATE = 65536
_TAGS = {"sim2real": "create-function-request-template-over-max-length-rejected"}
_SDL = "type Query {\n  filler: String\n}\nschema {\n  query: Query\n}\n"
_HEAD = '{"version":"2018-05-29","payload":"'
_TAIL = '"}'


def _template(total_chars: int) -> tuple[str, str]:
    """A NONE-source request template of exactly *total_chars*, and the payload string it returns."""
    payload = "z" * (total_chars - len(_HEAD) - len(_TAIL))
    text = _HEAD + payload + _TAIL
    assert len(text) == total_chars, f"built a {len(text)}-char template, wanted {total_chars}"
    return text, payload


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


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call succeeded: {result!r}")


def _wait_schema(appsync, api_id: str) -> None:
    """Poll the schema build to a terminal status; SUCCESS is required."""
    deadline = time.monotonic() + 120
    pause = 1.0
    while True:
        status = appsync.get_schema_creation_status(apiId=api_id)
        if status["status"] in ("SUCCESS", "FAILED", "NOT_APPLICABLE"):
            break
        assert time.monotonic() < deadline, f"schema build still {status!r} after 120 s"
        time.sleep(pause)
        pause = min(pause * 1.5, 8.0)
    assert status["status"] == "SUCCESS", f"schema build ended as {status!r}"


def _query(ctx, url: str, key: str) -> dict:
    """POST the filler query, retrying a client refusal while a new API key propagates."""
    body = {"query": "query { filler }"}
    last = None
    for attempt in range(10):
        resp = requests.post(
            url, json=body, headers={"x-api-key": key}, timeout=30, verify=ctx.http_verify
        )
        if resp.status_code == 200:
            return resp.json()
        last = (resp.status_code, resp.text[:300])
        if resp.status_code >= 500:
            raise AssertionError(f"GraphQL POST answered a server error: {last!r}")
        time.sleep(min(2 ** attempt, 10))
    raise AssertionError(f"the API key was never accepted; last answer {last!r}")


@tags(
    "axis:rejection",
    "cap:c3",
    "concern:negative-classes",
    "concern:data-plane",
    "dp:endpoint",
    "plane:control",
    "plane:data",
)
def run(ctx) -> None:
    """A function request template of exactly 65536 characters is stored and evaluated in full,
    while one character more is refused and creates no function.
    """
    appsync = ctx.client("appsync")
    api = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-tmplmax-"), authenticationType="API_KEY", tags=_TAGS
    )["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(
        _teardown(lambda: appsync.delete_graphql_api(apiId=api_id), "NotFoundException")
    )
    appsync.start_schema_creation(apiId=api_id, definition=_SDL.encode())
    _wait_schema(appsync, api_id)

    source = ctx.unique_name("sim2real_tmplmax_src_").replace("-", "_")
    appsync.create_data_source(apiId=api_id, name=source, type="NONE")
    ctx.on_cleanup(
        _teardown(
            lambda: appsync.delete_data_source(apiId=api_id, name=source), "NotFoundException"
        )
    )

    at_limit, payload = _template(_MAX_TEMPLATE)
    kept = ctx.unique_name("sim2real_tmplmax_ok_").replace("-", "_")
    fn = appsync.create_function(
        apiId=api_id,
        name=kept,
        dataSourceName=source,
        functionVersion="2018-05-29",
        requestMappingTemplate=at_limit,
        responseMappingTemplate="$util.toJson($ctx.result)",
    )["functionConfiguration"]
    fn_id = fn["functionId"]
    ctx.on_cleanup(
        _teardown(
            lambda: appsync.delete_function(apiId=api_id, functionId=fn_id), "NotFoundException"
        )
    )
    stored = appsync.get_function(apiId=api_id, functionId=fn_id)["functionConfiguration"]
    assert stored["requestMappingTemplate"] == at_limit, (
        f"GetFunction returned a {len(stored['requestMappingTemplate'])}-char request template, "
        f"expected the {_MAX_TEMPLATE}-char one sent"
    )

    over_limit, _ = _template(_MAX_TEMPLATE + 1)
    refused = ctx.unique_name("sim2real_tmplmax_over_").replace("-", "_")
    got = _refusal(
        lambda: appsync.create_function(
            apiId=api_id,
            name=refused,
            dataSourceName=source,
            functionVersion="2018-05-29",
            requestMappingTemplate=over_limit,
            responseMappingTemplate="$util.toJson($ctx.result)",
        )
    )
    want = ("BadRequestException", "Invalid request template given, must be less than 64kb in size.")
    assert got == want, (
        f"a {_MAX_TEMPLATE + 1}-char request template answered {got!r}"
    )

    names = set()
    token = None
    while True:
        page = appsync.list_functions(apiId=api_id, **({"nextToken": token} if token else {}))
        names |= {f["name"] for f in page["functions"]}
        token = page.get("nextToken")
        if not token:
            break
    assert names == {kept}, f"ListFunctions on the API holds {sorted(names)!r}, expected only {kept!r}"

    appsync.create_resolver(
        apiId=api_id,
        typeName="Query",
        fieldName="filler",
        kind="PIPELINE",
        pipelineConfig={"functions": [fn_id]},
        requestMappingTemplate="{}",
        responseMappingTemplate="$util.toJson($ctx.prev.result)",
    )
    ctx.on_cleanup(
        _teardown(
            lambda: appsync.delete_resolver(apiId=api_id, typeName="Query", fieldName="filler"),
            "NotFoundException",
        )
    )
    key = appsync.create_api_key(apiId=api_id, description="sim2real-tmplmax")["apiKey"]["id"]
    ctx.on_cleanup(
        _teardown(lambda: appsync.delete_api_key(apiId=api_id, id=key), "NotFoundException")
    )

    answer = _query(ctx, ctx.endpoint_url(api["uris"]["GRAPHQL"]), key)
    assert "errors" not in answer, f"the query returned errors: {answer.get('errors')!r}"
    served = (answer.get("data") or {}).get("filler")
    assert served == payload, (
        f"the field resolved to {len(served or '')} chars, expected the template's "
        f"{len(payload)}-char payload"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
