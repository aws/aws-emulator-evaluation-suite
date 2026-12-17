"""create-function-unsupported-function-version-rejected."""
from __future__ import annotations

import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-function-unsupported-function-version-rejected"
GROUP = "functions"
SERVICES = ["appsync"]

_SDL = "type Query { versioned: String }"
_REQUEST_VTL = '{"version": "2018-05-29", "payload": "served-by-versioned-function"}'
_RESPONSE_VTL = "$util.toJson($ctx.result)"


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a call that succeeds fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was accepted where a refusal was expected: {answer!r}")


def _teardown(undo, *gone: str):
    """A cleanup that raises unless ``undo`` succeeds or answers one of ``gone``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return run_undo


def _schema_ready(appsync, api_id: str) -> None:
    """Poll the schema build to SUCCESS; FAILED or a timeout fails the check."""
    deadline = time.monotonic() + 90
    while True:
        status = appsync.get_schema_creation_status(apiId=api_id)
        if status["status"] == "SUCCESS":
            return
        assert status["status"] != "FAILED", f"schema build failed: {status!r}"
        assert time.monotonic() < deadline, f"schema build not finished: {status!r}"
        time.sleep(2)


def _served(ctx, url: str, key: str, document: str, want) -> dict:
    """POST ``document`` with the API key until its data equals ``want``; return the last body."""
    endpoint = ctx.endpoint_url(url)
    deadline = time.monotonic() + 90
    body: dict = {}
    while True:
        reply = requests.post(
            endpoint,
            json={"query": document},
            headers={"x-api-key": key, "Content-Type": "application/json"},
            timeout=15,
            verify=ctx.http_verify,
        )
        if reply.status_code == 200:
            body = reply.json()
            if body.get("data") == want:
                return body
        else:
            body = {"status": reply.status_code, "text": reply.text[:300]}
        assert time.monotonic() < deadline, f"query never answered {want!r}; last {body!r}"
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
    """A VTL function whose functionVersion is not 2018-05-29 is refused and never created, while
    the same function at 2018-05-29 is created and serves a pipeline query over the endpoint.

    Reference: https://docs.aws.amazon.com/appsync/latest/APIReference/API_CreateFunction.html
    """
    appsync = ctx.client("appsync")
    api = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-fnver-"),
        authenticationType="API_KEY",
        tags={"sim2real": CHECK},
    )["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(
        _teardown(lambda a=api_id: appsync.delete_graphql_api(apiId=a), "NotFoundException")
    )
    appsync.start_schema_creation(apiId=api_id, definition=_SDL.encode())
    _schema_ready(appsync, api_id)
    source = appsync.create_data_source(apiId=api_id, name="localsource", type="NONE")
    assert source["dataSource"]["type"] == "NONE", f"data source came back as {source!r}"

    refused = _refusal(
        lambda: appsync.create_function(
            apiId=api_id,
            name="olderversion",
            dataSourceName="localsource",
            functionVersion="2017-02-28",
            requestMappingTemplate=_REQUEST_VTL,
            responseMappingTemplate=_RESPONSE_VTL,
        )
    )
    assert refused == (
        "BadRequestException",
        "Invalid function version, supported versions are (2018-05-29)",
    ), (
        f"a 2017-02-28 functionVersion was answered {refused!r}"
    )
    listed = [
        f["name"]
        for page in appsync.get_paginator("list_functions").paginate(apiId=api_id)
        for f in page["functions"]
    ]
    assert listed == [], f"the refused create still left functions {listed!r}"

    made = appsync.create_function(
        apiId=api_id,
        name="currentversion",
        dataSourceName="localsource",
        functionVersion="2018-05-29",
        requestMappingTemplate=_REQUEST_VTL,
        responseMappingTemplate=_RESPONSE_VTL,
    )["functionConfiguration"]
    fn_id = made["functionId"]
    read = appsync.get_function(apiId=api_id, functionId=fn_id)["functionConfiguration"]
    assert read["functionVersion"] == "2018-05-29", (
        f"the created function reads back functionVersion {read['functionVersion']!r}"
    )

    appsync.create_resolver(
        apiId=api_id,
        typeName="Query",
        fieldName="versioned",
        kind="PIPELINE",
        pipelineConfig={"functions": [fn_id]},
        requestMappingTemplate="{}",
        responseMappingTemplate="$util.toJson($ctx.prev.result)",
    )
    key = appsync.create_api_key(apiId=api_id)["apiKey"]["id"]
    body = _served(
        ctx, api["uris"]["GRAPHQL"], key, "{ versioned }",
        {"versioned": "served-by-versioned-function"},
    )
    assert "errors" not in body, f"the pipeline query carried errors {body!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
