"""update-function-code-without-runtime-rejected."""
from __future__ import annotations

import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-function-code-without-runtime-rejected"
GROUP = "functions"
SERVICES = ["appsync"]

_JS = {"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"}


def _code(word: str) -> str:
    return (
        f"export function request(ctx) {{ return {{ payload: '{word}' }}; }}\n"
        "export function response(ctx) { return ctx.result; }\n"
    )


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` meets; an accepted call raises instead."""
    try:
        value = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the update was accepted: {value!r}")


def _teardown(undo, *gone: str):
    """Cleanup for ``undo``: only the ``gone`` codes count as already deleted."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return run_undo


def _schema_built(appsync, api_id: str) -> None:
    deadline = time.monotonic() + 90
    while True:
        st = appsync.get_schema_creation_status(apiId=api_id)
        if st["status"] == "SUCCESS":
            return
        assert st["status"] != "FAILED", f"schema build failed: {st!r}"
        assert time.monotonic() < deadline, f"schema build pending: {st!r}"
        time.sleep(2)


def _answer(ctx, url: str, key: str, want: str) -> dict:
    """Query ``word`` through the endpoint until it answers ``want``."""
    address = ctx.endpoint_url(url)
    deadline = time.monotonic() + 120
    seen: dict = {}
    while True:
        r = requests.post(
            address,
            json={"query": "{ word }"},
            headers={"x-api-key": key, "Content-Type": "application/json"},
            timeout=15,
            verify=ctx.http_verify,
        )
        seen = r.json() if r.status_code == 200 else {"http": r.status_code, "text": r.text[:200]}
        if seen.get("data") == {"word": want}:
            return seen
        assert time.monotonic() < deadline, f"word never read {want!r}; last {seen!r}"
        time.sleep(2)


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
    """UpdateFunction with new code but no runtime is refused and the function keeps serving its
    old code; the same update naming APPSYNC_JS 1.0.0 takes effect in the next query.

    Reference: https://docs.aws.amazon.com/appsync/latest/APIReference/API_UpdateFunction.html
    """
    appsync = ctx.client("appsync")
    api = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-updfn-"),
        authenticationType="API_KEY",
        tags={"sim2real": CHECK},
    )["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(
        _teardown(lambda a=api_id: appsync.delete_graphql_api(apiId=a), "NotFoundException")
    )
    appsync.start_schema_creation(apiId=api_id, definition=b"type Query { word: String }")
    _schema_built(appsync, api_id)
    appsync.create_data_source(apiId=api_id, name="emptysource", type="NONE")
    fn_id = appsync.create_function(
        apiId=api_id, name="speaker", dataSourceName="emptysource", runtime=_JS,
        code=_code("first"),
    )["functionConfiguration"]["functionId"]
    appsync.create_resolver(
        apiId=api_id,
        typeName="Query",
        fieldName="word",
        kind="PIPELINE",
        pipelineConfig={"functions": [fn_id]},
        runtime=_JS,
        code="export function request(ctx) { return {}; }\n"
        "export function response(ctx) { return ctx.prev.result; }\n",
    )
    key = appsync.create_api_key(apiId=api_id)["apiKey"]["id"]
    _answer(ctx, api["uris"]["GRAPHQL"], key, "first")

    got = _refusal(
        lambda: appsync.update_function(
            apiId=api_id, functionId=fn_id, name="speaker", dataSourceName="emptysource",
            code=_code("second"),
        )
    )
    assert got == ("BadRequestException", "Runtime must be supplied."), (
        f"code without a runtime was answered {got!r}"
    )
    kept = appsync.get_function(apiId=api_id, functionId=fn_id)["functionConfiguration"]
    assert kept["code"] == _code("first"), f"the refused update changed the code: {kept!r}"
    assert kept["runtime"] == _JS, f"the refused update changed the runtime: {kept!r}"
    _answer(ctx, api["uris"]["GRAPHQL"], key, "first")

    updated = appsync.update_function(
        apiId=api_id, functionId=fn_id, name="speaker", dataSourceName="emptysource",
        runtime=_JS, code=_code("second"),
    )["functionConfiguration"]
    assert updated["code"] == _code("second"), f"the update returned {updated!r}"
    _answer(ctx, api["uris"]["GRAPHQL"], key, "second")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
