"""update-resolver-code-without-runtime-rejected."""
from __future__ import annotations

import json
import re
import ssl
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-resolver-code-without-runtime-rejected"
GROUP = "resolver-runtime"
SERVICES = ["appsync"]

_JS = {"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"}
_SCHEMA = "type Query {\n  answer: String\n}\n"
_VTL_REQUEST = '{"version": "2018-05-29", "payload": "vtl-answer"}'
_VTL_RESPONSE = "$util.toJson($ctx.result)"


def _module(value: str) -> str:
    """An APPSYNC_JS unit resolver on a NONE source that answers ``value``."""
    return (
        "export function request(ctx) {\n"
        f"  return {{ payload: {json.dumps(value)} }};\n"
        "}\n"
        "export function response(ctx) {\n"
        "  return ctx.result;\n"
        "}\n"
    )


def _gone_ok(undo, *missing: str):
    """Cleanup calling ``undo``; only the named not-found codes count as already deleted."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return call


def _refused(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an accepted call fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"call was accepted, answering {answer!r}")


def _ssl_context(verify):
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _post(ctx, url: str, key: str, query: str):
    """(status, decoded body) of one GraphQL POST; status None when no answer came back."""
    req = urllib.request.Request(
        url,
        data=json.dumps({"query": query}).encode(),
        headers={"Content-Type": "application/json", "x-api-key": key},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=20, context=_ssl_context(ctx.http_verify)) as r:
            return r.status, json.loads(r.read())
    except urllib.error.HTTPError as exc:
        return exc.code, None
    except OSError:
        return None, None


def _await_data(ctx, url: str, key: str, query: str, want: dict, budget: float = 120.0) -> dict:
    """Poll the endpoint until ``query`` answers exactly ``want``; raise with the last answer."""
    left = ctx.time_left()
    left = 900.0 if left is None else left
    deadline = time.monotonic() + max(10.0, min(budget, left - 60))
    last = None
    while True:
        status, body = _post(ctx, url, key, query)
        last = (status, body)
        if status == 200 and body and body.get("data") == want and not body.get("errors"):
            return body
        if time.monotonic() > deadline:
            raise AssertionError(f"{query!r} never answered {want!r}; last answer {last!r}")
        time.sleep(2)


def _schema(appsync, api_id: str) -> None:
    appsync.start_schema_creation(apiId=api_id, definition=_SCHEMA.encode())
    deadline = time.monotonic() + 120
    while True:
        got = appsync.get_schema_creation_status(apiId=api_id)
        if got["status"] in ("SUCCESS", "ACTIVE"):
            return
        assert got["status"] != "FAILED", f"schema was not accepted: {got!r}"
        assert time.monotonic() < deadline, f"schema still {got['status']!r} after 120 s"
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
    """UpdateResolver that moves a VTL resolver to code without naming a runtime is refused and the
    resolver keeps its templates and VTL answer; the same update with APPSYNC_JS switches it to JS.

    Reference: https://docs.aws.amazon.com/appsync/latest/APIReference/API_UpdateResolver.html
    """
    appsync = ctx.client("appsync")
    api = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-updrun-"),
        authenticationType="API_KEY",
        tags={"sim2real": CHECK},
    )["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_gone_ok(lambda: appsync.delete_graphql_api(apiId=api_id), "NotFoundException"))
    assert re.fullmatch(r"[a-z0-9]{26}", api_id or ""), f"CreateGraphqlApi answered apiId {api_id!r}"

    _schema(appsync, api_id)
    appsync.create_data_source(apiId=api_id, name="nonesrc", type="NONE")
    ctx.on_cleanup(
        _gone_ok(lambda: appsync.delete_data_source(apiId=api_id, name="nonesrc"),
                 "NotFoundException")
    )

    made = appsync.create_resolver(
        apiId=api_id, typeName="Query", fieldName="answer", dataSourceName="nonesrc",
        requestMappingTemplate=_VTL_REQUEST, responseMappingTemplate=_VTL_RESPONSE,
    )["resolver"]
    ctx.on_cleanup(
        _gone_ok(lambda: appsync.delete_resolver(apiId=api_id, typeName="Query", fieldName="answer"),
                 "NotFoundException")
    )
    assert made.get("runtime") is None, f"a VTL resolver reads runtime {made.get('runtime')!r}"

    key = appsync.create_api_key(apiId=api_id, description="sim2real update runtime probe")[
        "apiKey"
    ]["id"]
    ctx.on_cleanup(
        _gone_ok(lambda: appsync.delete_api_key(apiId=api_id, id=key), "NotFoundException")
    )
    assert re.fullmatch(r"da2-[a-z0-9]{26}", key or ""), f"CreateApiKey answered id {key!r}"
    published = api["uris"]["GRAPHQL"]
    assert re.fullmatch(
        rf"https://[a-z0-9]{{26}}\.appsync-api\.{re.escape(ctx.region)}\.[a-z0-9.-]+/graphql",
        published or "",
    ), f"CreateGraphqlApi published GRAPHQL URI {published!r}"
    url = ctx.endpoint_url(published)
    _await_data(ctx, url, key, "query { answer }", {"answer": "vtl-answer"})

    got = _refused(
        lambda: appsync.update_resolver(
            apiId=api_id, typeName="Query", fieldName="answer", dataSourceName="nonesrc",
            code=_module("js-answer"),
        )
    )
    assert got == ("BadRequestException", "Runtime must be supplied."), (
        f"an update carrying code and no runtime was answered {got!r}"
    )

    kept = appsync.get_resolver(apiId=api_id, typeName="Query", fieldName="answer")["resolver"]
    assert (kept.get("requestMappingTemplate"), kept.get("responseMappingTemplate")) == (
        _VTL_REQUEST, _VTL_RESPONSE
    ), f"the refused update changed the templates: {kept!r}"
    assert kept.get("runtime") is None and kept.get("code") is None, (
        f"the refused update left runtime {kept.get('runtime')!r} and code {kept.get('code')!r}"
    )
    _await_data(ctx, url, key, "query { answer }", {"answer": "vtl-answer"})

    moved = appsync.update_resolver(
        apiId=api_id, typeName="Query", fieldName="answer", dataSourceName="nonesrc",
        runtime=_JS, code=_module("js-answer"),
    )["resolver"]
    assert moved["runtime"] == _JS, f"the update with a runtime reads runtime {moved.get('runtime')!r}"
    _await_data(ctx, url, key, "query { answer }", {"answer": "js-answer"})


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
