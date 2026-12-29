"""create-resolver-none-source-absent-response-template-rejected."""
from __future__ import annotations

import re
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-resolver-none-source-absent-response-template-rejected"
GROUP = "resolvers"
SERVICES = ["appsync"]

_SDL = b"type Query { motto: String }"
_ASK = '{"version": "2017-02-28", "payload": {"motto": "carpe diem"}}'
_ANSWER = "$util.toJson($context.result.motto)"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_seconds(ctx, want: float) -> float:
    left = ctx.time_left()
    return want if left is None else max(5.0, min(want, left - 60))


def _refused(fn) -> tuple[str, str]:
    """(code, message) of the refusal; an accepted call fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was accepted: {answer!r}")


def _schema_ready(appsync, api_id: str, ctx) -> None:
    deadline = time.monotonic() + _wait_seconds(ctx, 120)
    while True:
        state = appsync.get_schema_creation_status(apiId=api_id)
        if state["status"] == "SUCCESS":
            return
        assert state["status"] != "FAILED", f"the schema did not build: {state!r}"
        assert time.monotonic() < deadline, f"the schema never finished building: {state!r}"
        time.sleep(2)


def _motto_until(ctx, url: str, key: str, want) -> dict:
    """Ask for ``motto`` until the data equals ``want``; returns the last GraphQL body."""
    target = ctx.endpoint_url(url)
    deadline = time.monotonic() + _wait_seconds(ctx, 120)
    body: dict = {}
    while True:
        reply = requests.post(
            target,
            json={"query": "query { motto }"},
            headers={"x-api-key": key},
            verify=ctx.http_verify,
            timeout=20,
        )
        body = reply.json() if reply.status_code == 200 else {"status": reply.status_code}
        if body.get("data") == want:
            return body
        assert time.monotonic() < deadline, f"motto never read {want!r}; last answer {body!r}"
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
    """A VTL unit resolver on a NONE data source sent with no response mapping template is
    refused with BadRequestException, no resolver exists and the field reads null; the same
    resolver with its response template serves the payload.

    Reference: https://docs.aws.amazon.com/appsync/latest/APIReference/API_CreateResolver.html
    """
    appsync = ctx.client("appsync")
    api = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-noresp-"),
        authenticationType="API_KEY",
        tags={"sim2real": CHECK},
    )["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(
        _teardown(lambda a=api_id: appsync.delete_graphql_api(apiId=a), "NotFoundException")
    )
    assert re.fullmatch(r"[0-9a-z]{26}", api_id), f"the API id reads {api_id!r}"
    url = api["uris"]["GRAPHQL"]
    region = re.escape(ctx.region)
    url_form = r"https://[0-9a-z]{26}\.appsync-api\." + region + r"\.[^/]+/graphql"
    assert re.fullmatch(url_form, url), f"the GraphQL URI reads {url!r}"
    appsync.start_schema_creation(apiId=api_id, definition=_SDL)
    _schema_ready(appsync, api_id, ctx)
    appsync.create_data_source(apiId=api_id, name="local", type="NONE")
    key = appsync.create_api_key(apiId=api_id)["apiKey"]["id"]
    assert re.fullmatch(r"da2-[0-9a-z]{26}", key), f"the API key id reads {key!r}"

    code, message = _refused(
        lambda: appsync.create_resolver(
            apiId=api_id,
            typeName="Query",
            fieldName="motto",
            dataSourceName="local",
            requestMappingTemplate=_ASK,
        )
    )
    assert (code, message) == ("BadRequestException", "Response mapping template not specified."), (
        f"a resolver with no response template was answered {code!r}: {message!r}"
    )
    code, message = _refused(
        lambda: appsync.get_resolver(apiId=api_id, typeName="Query", fieldName="motto")
    )
    assert (code, message) == ("NotFoundException", "No resolver found."), (
        f"reading the refused resolver gave {code!r}: {message!r}"
    )
    unresolved = _motto_until(ctx, url, key, {"motto": None})
    assert "errors" not in unresolved, f"the unresolved field carried errors: {unresolved!r}"

    made = appsync.create_resolver(
        apiId=api_id,
        typeName="Query",
        fieldName="motto",
        dataSourceName="local",
        requestMappingTemplate=_ASK,
        responseMappingTemplate=_ANSWER,
    )["resolver"]
    assert made.get("responseMappingTemplate") == _ANSWER, f"the resolver stored {made!r}"
    stored = appsync.get_resolver(apiId=api_id, typeName="Query", fieldName="motto")["resolver"]
    assert (stored.get("kind"), stored.get("dataSourceName")) == ("UNIT", "local"), (
        f"the resolver read back as {stored!r}"
    )
    served = _motto_until(ctx, url, key, {"motto": "carpe diem"})
    assert "errors" not in served, f"the resolved field carried errors: {served!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
