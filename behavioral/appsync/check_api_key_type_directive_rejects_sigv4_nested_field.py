"""api-key-type-directive-rejects-sigv4-nested-field."""
from __future__ import annotations

import json
import time

import requests
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "api-key-type-directive-rejects-sigv4-nested-field"
GROUP = "auth-directives"
SERVICES = ["appsync"]

# Query.ticket admits both modes; the Ticket type itself admits only API_KEY.
SCHEMA = """schema { query: Query }
type Ticket @aws_api_key {
  code: String
}
type Query {
  ticket(code: String!): Ticket @aws_api_key @aws_iam
}
"""

TICKET_REQUEST = '{"version": "2018-05-29", "payload": {"code": $util.toJson($ctx.args.code)}}'
TICKET_RESPONSE = "$util.toJson($ctx.result)"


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


def _graphql(ctx, url, query, extra_headers):
    """Send ``query`` to the GraphQL endpoint and return (HTTP status, JSON body)."""
    resp = requests.post(
        url,
        data=json.dumps({"query": query}),
        headers={"Content-Type": "application/json", **extra_headers},
        timeout=30,
        verify=ctx.http_verify,
    )
    return resp.status_code, resp.json()


def _sigv4(ctx, url, query):
    """Authorization headers that sign ``query`` for appsync with the run's keys."""
    env = ctx.subprocess_env()
    creds = Credentials(
        env["AWS_ACCESS_KEY_ID"], env["AWS_SECRET_ACCESS_KEY"], env.get("AWS_SESSION_TOKEN")
    )
    signed = AWSRequest(
        method="POST",
        url=url,
        data=json.dumps({"query": query}),
        headers={"Content-Type": "application/json"},
    )
    SigV4Auth(creds, "appsync", ctx.region).add_auth(signed)
    return {k: v for k, v in signed.headers.items() if k.lower() != "content-type"}


def _until(read, ok, label, *, budget_s=180.0):
    """Repeat ``read()`` until ``ok`` accepts it, raising with the last answer at the deadline."""
    deadline = time.monotonic() + budget_s
    while True:
        answer = read()
        if ok(answer):
            return answer
        if time.monotonic() > deadline:
            raise AssertionError(f"{label}: not reached in {budget_s}s, last {answer!r}")
        time.sleep(2)


@tags(
    "axis:rejection",
    "cap:c3",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """An object type marked only @aws_api_key nulls its field for a SigV4 caller with one
    Unauthorized error at the nested path, though the parent field admits IAM; a key reads it.
    """
    appsync = ctx.client("appsync")
    api = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-keytype-"),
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
    state = _until(
        lambda: appsync.get_schema_creation_status(apiId=api_id),
        lambda r: r["status"] not in ("PROCESSING", "NOT_APPLICABLE"),
        "schema creation",
    )
    assert state["status"] == "SUCCESS", f"schema creation ended {state!r}"

    appsync.create_data_source(apiId=api_id, name="ticket_source", type="NONE")
    ctx.on_cleanup(
        _teardown(
            lambda: appsync.delete_data_source(apiId=api_id, name="ticket_source"),
            "NotFoundException",
        )
    )
    appsync.create_resolver(
        apiId=api_id,
        typeName="Query",
        fieldName="ticket",
        dataSourceName="ticket_source",
        requestMappingTemplate=TICKET_REQUEST,
        responseMappingTemplate=TICKET_RESPONSE,
    )
    ctx.on_cleanup(
        _teardown(
            lambda: appsync.delete_resolver(apiId=api_id, typeName="Query", fieldName="ticket"),
            "NotFoundException",
        )
    )
    key = appsync.create_api_key(apiId=api_id)["apiKey"]["id"]
    code = ctx.unique_name("t")
    query = f'query {{ ticket(code: "{code}") {{ code }} }}'

    status, body = _until(
        lambda: _graphql(ctx, url, query, {"x-api-key": key}),
        lambda r: r[0] == 200 and "data" in r[1],
        "an API-key read of the Ticket type",
    )
    assert body == {"data": {"ticket": {"code": code}}}, f"the key read Ticket as {body!r}"

    status, body = _graphql(ctx, url, query, _sigv4(ctx, url, query))
    assert status == 200, f"the nested denial answered HTTP {status}: {body!r}"
    assert body.get("data") == {"ticket": {"code": None}}, (
        f"a SigV4 read of the API-key-only type returned data {body.get('data')!r}"
    )
    errors = body.get("errors")
    assert isinstance(errors, list) and len(errors) == 1, f"expected one error, got {errors!r}"
    got = (errors[0].get("errorType"), errors[0].get("message"), errors[0].get("path"))
    assert got == ("Unauthorized", "Not Authorized to access code on type Ticket", ["ticket", "code"]), (
        f"the SigV4 read of Ticket.code was refused as {got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
