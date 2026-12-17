"""create-resolver-none-source-without-request-template-rejected."""
from __future__ import annotations

import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-resolver-none-source-without-request-template-rejected"
GROUP = "resolvers"
SERVICES = ["appsync"]

_REQUEST = '{"version": "2018-05-29", "payload": {"greeting": "hello from none"}}'
_RESPONSE = "$util.toJson($ctx.result.greeting)"


def _refusal(fn) -> tuple[str, str]:
    """The refusal ``fn`` meets as (code, message); a success fails the check with its answer."""
    try:
        reply = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the resolver was created without its template: {reply!r}")


def _teardown(undo, *gone: str):
    """Cleanup running ``undo``; an error other than the ``gone`` codes is raised."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return run_undo


def _built(appsync, api_id: str) -> None:
    deadline = time.monotonic() + 90
    while True:
        s = appsync.get_schema_creation_status(apiId=api_id)
        if s["status"] == "SUCCESS":
            return
        assert s["status"] != "FAILED", f"the schema failed to build: {s!r}"
        assert time.monotonic() < deadline, f"the schema is still building: {s!r}"
        time.sleep(2)


def _query(ctx, url: str, key: str, want) -> dict:
    """POST the greeting query until its data equals ``want``."""
    dial = ctx.endpoint_url(url)
    deadline = time.monotonic() + 90
    last: dict = {}
    while True:
        r = requests.post(
            dial,
            json={"query": "{ greeting }"},
            headers={"x-api-key": key, "Content-Type": "application/json"},
            timeout=15,
            verify=ctx.http_verify,
        )
        last = r.json() if r.status_code == 200 else {"http": r.status_code}
        if last.get("data") == want:
            return last
        assert time.monotonic() < deadline, f"data never became {want!r}; last {last!r}"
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
    """A VTL unit resolver on a NONE data source that omits its request mapping template is
    refused and leaves the field unresolved; with the template the field serves its payload.

    Reference: https://docs.aws.amazon.com/appsync/latest/APIReference/API_CreateResolver.html
    """
    appsync = ctx.client("appsync")
    api = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-notpl-"),
        authenticationType="API_KEY",
        tags={"sim2real": CHECK},
    )["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(
        _teardown(lambda a=api_id: appsync.delete_graphql_api(apiId=a), "NotFoundException")
    )
    appsync.start_schema_creation(apiId=api_id, definition=b"type Query { greeting: String }")
    _built(appsync, api_id)
    appsync.create_data_source(apiId=api_id, name="passthrough", type="NONE")

    got = _refusal(
        lambda: appsync.create_resolver(
            apiId=api_id, typeName="Query", fieldName="greeting", kind="UNIT",
            dataSourceName="passthrough", responseMappingTemplate=_RESPONSE,
        )
    )
    assert got == ("BadRequestException", "Request mapping template not specified."), (
        f"a resolver without a request template was answered {got!r}"
    )
    missing = _refusal(
        lambda: appsync.get_resolver(apiId=api_id, typeName="Query", fieldName="greeting")
    )
    assert missing == ("NotFoundException", "No resolver found."), (
        f"after the refused create the resolver read gave {missing!r}"
    )
    key = appsync.create_api_key(apiId=api_id)["apiKey"]["id"]
    _query(ctx, api["uris"]["GRAPHQL"], key, {"greeting": None})

    made = appsync.create_resolver(
        apiId=api_id, typeName="Query", fieldName="greeting", kind="UNIT",
        dataSourceName="passthrough", requestMappingTemplate=_REQUEST,
        responseMappingTemplate=_RESPONSE,
    )["resolver"]
    assert made["requestMappingTemplate"] == _REQUEST, f"resolver stored {made!r}"
    body = _query(ctx, api["uris"]["GRAPHQL"], key, {"greeting": "hello from none"})
    assert "errors" not in body, f"the resolved query carried errors {body!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
