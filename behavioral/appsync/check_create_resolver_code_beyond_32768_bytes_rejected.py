"""create-resolver-code-beyond-32768-bytes-rejected."""
from __future__ import annotations

import time

import requests
from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-resolver-code-beyond-32768-bytes-rejected"
GROUP = "resolver-code-bounds"
SERVICES = ["appsync"]

_CODE_LIMIT = 32768
_SDL = "type Query {\n  atLimit: String\n  overLimit: String\n  blank: String\n}\n"
_JS_BODY = (
    "export function request(ctx) {\n"
    "  return { payload: 'served-at-limit' };\n"
    "}\n"
    "export function response(ctx) {\n"
    "  return ctx.result;\n"
    "}\n"
)
_RUNTIME = {"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"}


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


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a call that succeeds fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _padded_code(total: int) -> str:
    """A valid APPSYNC_JS module of exactly ``total`` ASCII bytes, padded by a trailing comment."""
    filler = total - len(_JS_BODY) - len("//\n")
    return _JS_BODY + "//" + "p" * filler + "\n"


def _schema_ready(appsync, api_id: str) -> None:
    appsync.start_schema_creation(apiId=api_id, definition=_SDL.encode())
    deadline = time.monotonic() + 120
    while True:
        status = appsync.get_schema_creation_status(apiId=api_id)
        if status["status"] in ("SUCCESS", "ACTIVE"):
            return
        assert status["status"] != "FAILED", f"schema creation failed: {status!r}"
        assert time.monotonic() < deadline, f"schema still {status['status']!r} after 120 s"
        time.sleep(2)


def _query(ctx, url: str, key: str, text: str) -> tuple[int, dict]:
    resp = requests.post(
        url,
        json={"query": text},
        headers={"x-api-key": key, "Content-Type": "application/json"},
        verify=ctx.http_verify,
        timeout=30,
    )
    return resp.status_code, resp.json()


@tags(
    "axis:rejection",
    "cap:c3",
    "concern:negative-classes",
    "concern:data-plane",
    "plane:control",
    "plane:data",
    "dp:endpoint",
)
def run(ctx) -> None:
    """A resolver's APPSYNC_JS code may be 32768 bytes and no longer: one byte more is refused
    with no resolver left behind, while the code at the ceiling serves queries.
    """
    appsync = ctx.client("appsync")
    unchecked = ctx.client("appsync", config=Config(parameter_validation=False))

    api = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-rcode-"),
        authenticationType="API_KEY",
        tags={"sim2real": CHECK},
    )["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_teardown(lambda: appsync.delete_graphql_api(apiId=api_id), "NotFoundException"))

    _schema_ready(appsync, api_id)
    appsync.create_data_source(apiId=api_id, name="localsrc", type="NONE")
    ctx.on_cleanup(
        _teardown(
            lambda: appsync.delete_data_source(apiId=api_id, name="localsrc"), "NotFoundException"
        )
    )

    at_limit = _padded_code(_CODE_LIMIT)
    assert len(at_limit.encode()) == _CODE_LIMIT, f"built {len(at_limit.encode())} bytes"
    made = appsync.create_resolver(
        apiId=api_id, typeName="Query", fieldName="atLimit", dataSourceName="localsrc",
        runtime=_RUNTIME, code=at_limit,
    )["resolver"]
    ctx.on_cleanup(
        _teardown(
            lambda: appsync.delete_resolver(apiId=api_id, typeName="Query", fieldName="atLimit"),
            "NotFoundException",
        )
    )
    assert made["fieldName"] == "atLimit", f"created resolver for {made['fieldName']!r}"

    over = _padded_code(_CODE_LIMIT + 1)
    code, message = _refusal(
        lambda: appsync.create_resolver(
            apiId=api_id, typeName="Query", fieldName="overLimit", dataSourceName="localsrc",
            runtime=_RUNTIME, code=over,
        )
    )
    assert (code, message) == (
        "BadRequestException",
        f"Code must be {_CODE_LIMIT} bytes or less",
    ), (
        f"{_CODE_LIMIT + 1}-byte code answered {code!r}: {message!r}"
    )

    code, message = _refusal(
        lambda: unchecked.create_resolver(
            apiId=api_id, typeName="Query", fieldName="blank", dataSourceName="localsrc",
            runtime=_RUNTIME, code="",
        )
    )
    assert (code, message) == (
        "BadRequestException",
        "Code must be provided for the provided runtime.",
    ), (
        f"empty code answered {code!r}: {message!r}"
    )

    for field in ("overLimit", "blank"):
        code, message = _refusal(
            lambda f=field: appsync.get_resolver(apiId=api_id, typeName="Query", fieldName=f)
        )
        assert code == "NotFoundException", f"refused resolver {field!r} read gave {code!r}"
        assert message == "No resolver found.", f"refused resolver {field!r} read said {message!r}"

    pages = appsync.get_paginator("list_resolvers").paginate(apiId=api_id, typeName="Query")
    fields = sorted(r["fieldName"] for page in pages for r in page["resolvers"])
    assert fields == ["atLimit"], f"Query resolvers after the refusals: {fields!r}"

    key_id = appsync.create_api_key(apiId=api_id, description="sim2real resolver code probe")[
        "apiKey"
    ]["id"]
    ctx.on_cleanup(
        _teardown(lambda: appsync.delete_api_key(apiId=api_id, id=key_id), "NotFoundException")
    )
    url = ctx.endpoint_url(api["uris"]["GRAPHQL"])
    deadline = time.monotonic() + 90
    while True:
        status, body = _query(ctx, url, key_id, "query { atLimit }")
        if status == 200 and "errors" not in body:
            break
        assert time.monotonic() < deadline, f"query never succeeded: {status} {body!r}"
        time.sleep(3)
    assert body["data"] == {"atLimit": "served-at-limit"}, f"query returned {body!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
