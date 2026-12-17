"""create-function-runtime-without-code-rejected."""
from __future__ import annotations

import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-function-runtime-without-code-rejected"
GROUP = "functions"
SERVICES = ["appsync"]

_RUNTIME = {"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"}
_FUNCTION_JS = (
    "export function request(ctx) { return { payload: 'js-step-' + ctx.args.tag }; }\n"
    "export function response(ctx) { return ctx.result; }\n"
)
_RESOLVER_JS = (
    "export function request(ctx) { return {}; }\n"
    "export function response(ctx) { return ctx.prev.result; }\n"
)


def _refusal(fn) -> tuple[str, str]:
    """Code and message of the error ``fn`` raises; its success is a failure of the check."""
    try:
        outcome = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the service answered {outcome!r}")


def _teardown(undo, *gone: str):
    """Run ``undo`` at cleanup; any error but the ``gone`` codes propagates."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return run_undo


def _await_schema(appsync, api_id: str) -> None:
    deadline = time.monotonic() + 90
    while True:
        state = appsync.get_schema_creation_status(apiId=api_id)
        if state["status"] == "SUCCESS":
            return
        assert state["status"] != "FAILED", f"schema did not build: {state!r}"
        assert time.monotonic() < deadline, f"schema still building: {state!r}"
        time.sleep(2)


def _graphql(ctx, url: str, key: str, document: str, expected) -> dict:
    """Post ``document`` until its data is ``expected``, returning the body that matched."""
    target = ctx.endpoint_url(url)
    deadline = time.monotonic() + 90
    last: dict = {}
    while True:
        resp = requests.post(
            target,
            json={"query": document},
            headers={"x-api-key": key, "Content-Type": "application/json"},
            timeout=15,
            verify=ctx.http_verify,
        )
        last = resp.json() if resp.status_code == 200 else {"http": resp.status_code}
        if last.get("data") == expected:
            return last
        assert time.monotonic() < deadline, f"no answer {expected!r}; last body {last!r}"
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
    """A function that names the APPSYNC_JS runtime but carries no code is refused and absent,
    while the same function with code is created and runs in a pipeline query.

    Reference: https://docs.aws.amazon.com/appsync/latest/APIReference/API_AppSyncRuntime.html
    """
    appsync = ctx.client("appsync")
    api = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-rtcode-"),
        authenticationType="API_KEY",
        tags={"sim2real": CHECK},
    )["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(
        _teardown(lambda a=api_id: appsync.delete_graphql_api(apiId=a), "NotFoundException")
    )
    appsync.start_schema_creation(
        apiId=api_id, definition=b"type Query { step(tag: String!): String }"
    )
    _await_schema(appsync, api_id)
    appsync.create_data_source(apiId=api_id, name="noopsource", type="NONE")

    got = _refusal(
        lambda: appsync.create_function(
            apiId=api_id, name="codeless", dataSourceName="noopsource", runtime=_RUNTIME
        )
    )
    assert got == ("BadRequestException", "Code must be provided for the provided runtime."), (
        f"a runtime with no code was answered {got!r}"
    )
    names = [
        f["name"]
        for page in appsync.get_paginator("list_functions").paginate(apiId=api_id)
        for f in page["functions"]
    ]
    assert "codeless" not in names, f"the refused function is listed: {names!r}"

    fn = appsync.create_function(
        apiId=api_id,
        name="withcode",
        dataSourceName="noopsource",
        runtime=_RUNTIME,
        code=_FUNCTION_JS,
    )["functionConfiguration"]
    stored = appsync.get_function(apiId=api_id, functionId=fn["functionId"])
    assert stored["functionConfiguration"]["runtime"] == _RUNTIME, (
        f"the function reads back runtime {stored['functionConfiguration'].get('runtime')!r}"
    )
    assert stored["functionConfiguration"]["code"] == _FUNCTION_JS, "stored code differs"

    appsync.create_resolver(
        apiId=api_id,
        typeName="Query",
        fieldName="step",
        kind="PIPELINE",
        pipelineConfig={"functions": [fn["functionId"]]},
        runtime=_RUNTIME,
        code=_RESOLVER_JS,
    )
    key = appsync.create_api_key(apiId=api_id)["apiKey"]["id"]
    body = _graphql(
        ctx, api["uris"]["GRAPHQL"], key, '{ step(tag: "alpha") }', {"step": "js-step-alpha"}
    )
    assert "errors" not in body, f"the query answered errors {body!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
