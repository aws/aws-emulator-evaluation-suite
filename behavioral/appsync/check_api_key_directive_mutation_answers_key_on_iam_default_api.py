"""api-key-directive-mutation-answers-key-on-iam-default-api."""
from __future__ import annotations

import json
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "api-key-directive-mutation-answers-key-on-iam-default-api"
GROUP = "auth-directives"
SERVICES = ["appsync"]

SCHEMA = """schema { query: Query mutation: Mutation }
type Query {
  ledger(entry: String!): String
}
type Mutation {
  stamp(entry: String!): String @aws_api_key
}
"""

PASS_THROUGH = '{"version": "2018-05-29", "payload": $util.toJson($ctx.args.entry)}'
RESULT = "$util.toJson($ctx.result)"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _with_key(ctx, url, key, document):
    """POST ``document`` with ``x-api-key: key``; returns the status and the parsed body."""
    resp = requests.post(
        url,
        data=json.dumps({"query": document}),
        headers={"Content-Type": "application/json", "x-api-key": key},
        timeout=30,
        verify=ctx.http_verify,
    )
    return resp.status_code, resp.json()


def _settle(fetch, accept, label, *, budget_s=180.0):
    """Poll ``fetch()`` until ``accept`` holds; raise with the last value when time runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        value = fetch()
        if accept(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{label} never held within {budget_s}s; last {value!r}")
        time.sleep(2)


@tags(
    "axis:happy-path",
    "cap:c3",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """On an IAM-default API, an @aws_api_key mutation answers an API-key caller with its
    resolved value, the unmarked query field refuses that key, and a deleted key is refused.
    """
    appsync = ctx.client("appsync")
    api = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-keymut-"),
        authenticationType="AWS_IAM",
        additionalAuthenticationProviders=[{"authenticationType": "API_KEY"}],
        tags={"sim2real": CHECK},
    )["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(
        _teardown(lambda a=api_id: appsync.delete_graphql_api(apiId=a), "NotFoundException")
    )
    url = ctx.endpoint_url(api["uris"]["GRAPHQL"])

    appsync.start_schema_creation(apiId=api_id, definition=SCHEMA.encode())
    built = _settle(
        lambda: appsync.get_schema_creation_status(apiId=api_id),
        lambda r: r["status"] not in ("PROCESSING", "NOT_APPLICABLE"),
        "schema creation",
    )
    assert built["status"] == "SUCCESS", f"schema creation ended {built!r}"

    appsync.create_data_source(apiId=api_id, name="pass_source", type="NONE")
    ctx.on_cleanup(
        _teardown(
            lambda: appsync.delete_data_source(apiId=api_id, name="pass_source"),
            "NotFoundException",
        )
    )
    for type_name, field in (("Mutation", "stamp"), ("Query", "ledger")):
        appsync.create_resolver(
            apiId=api_id,
            typeName=type_name,
            fieldName=field,
            dataSourceName="pass_source",
            requestMappingTemplate=PASS_THROUGH,
            responseMappingTemplate=RESULT,
        )
        ctx.on_cleanup(
            _teardown(
                lambda t=type_name, f=field: appsync.delete_resolver(
                    apiId=api_id, typeName=t, fieldName=f
                ),
                "NotFoundException",
            )
        )
    key = appsync.create_api_key(apiId=api_id)["apiKey"]["id"]
    ctx.on_cleanup(
        _teardown(lambda: appsync.delete_api_key(apiId=api_id, id=key), "NotFoundException")
    )
    entry = ctx.unique_name("e")

    mutation = f'mutation {{ stamp(entry: "{entry}") }}'
    status, body = _settle(
        lambda: _with_key(ctx, url, key, mutation),
        lambda r: r[0] == 200 and "data" in r[1],
        "the API key running the @aws_api_key mutation",
    )
    assert body == {"data": {"stamp": entry}}, f"the @aws_api_key mutation answered {body!r}"

    status, body = _with_key(ctx, url, key, f'query {{ ledger(entry: "{entry}") }}')
    assert status == 200, f"the unmarked field answered the key with HTTP {status}: {body!r}"
    assert body.get("data") == {"ledger": None}, f"the unmarked field answered the key {body!r}"
    errs = body.get("errors") or []
    got = [(e.get("errorType"), e.get("message"), e.get("path")) for e in errs]
    assert got == [("Unauthorized", "Not Authorized to access ledger on type Query", ["ledger"])], (
        f"the IAM-default field refused the API key as {got!r}"
    )

    appsync.delete_api_key(apiId=api_id, id=key)
    status, body = _settle(
        lambda: _with_key(ctx, url, key, mutation),
        lambda r: r[0] != 200,
        "the deleted key being refused",
    )
    got = (status, [(e.get("errorType"), e.get("message")) for e in body.get("errors") or []])
    assert got == (401, [("UnauthorizedException", "You are not authorized to make this call.")]), (
        f"a deleted API key was answered {got!r}: {body!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
