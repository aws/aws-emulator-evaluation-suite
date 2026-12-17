"""js-extensions-subscription-calls-outside-their-handler-leave-the-answer-intact."""
from __future__ import annotations

import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "js-extensions-subscription-calls-outside-their-handler-leave-the-answer-intact"
GROUP = "data-plane"
SERVICES = ["appsync"]

_SDL = """
type Ticket {
  id: ID!
}

type Query {
  watch(id: ID!): Ticket
  inspect(id: ID!): Ticket
}

type Mutation {
  close(id: ID!): Ticket
  reopen(id: ID!): Ticket
}

type Subscription {
  onClose: Ticket @aws_subscribe(mutations: ["close"])
}
"""

_PRELUDE = """import { util, extensions } from '@aws-appsync/utils';

export function request(ctx) {
  return { payload: { id: ctx.args.id } };
}

"""

# Each field's response handler makes one extensions call and then returns the ticket it was given.
_CALLS = {
    "watch": "extensions.setSubscriptionFilter("
             "util.transform.toSubscriptionFilter({ id: { eq: ctx.result.id } }));",
    "inspect": "extensions.invalidateSubscriptions("
               "{ subscriptionField: 'onClose', payload: { id: ctx.result.id } });",
    "close": "extensions.invalidateSubscriptions("
             "{ subscriptionField: 'onClose', payload: { id: ctx.result.id } });",
    "reopen": "extensions.invalidateSubscriptions("
              "{ subscriptionField: 'onReopen', payload: { id: ctx.result.id } });",
}


def _handler(field: str) -> str:
    return _PRELUDE + (
        "export function response(ctx) {\n  " + _CALLS[field] + "\n  return ctx.result;\n}\n"
    )


def _unless_gone(undo):
    """Run ``undo``; AppSync answers NotFoundException once the resource is already deleted."""

    def _go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFoundException":
                raise

    return _go


def _schema_active(appsync, api_id: str, limit_s: float = 120.0) -> None:
    stop = time.monotonic() + limit_s
    while True:
        state = appsync.get_schema_creation_status(apiId=api_id)
        if state["status"] == "SUCCESS":
            return
        assert state["status"] != "FAILED", f"schema refused: {state.get('details')!r}"
        assert time.monotonic() < stop, f"schema still {state['status']!r} after {limit_s}s"
        time.sleep(2)


def _unserved(answer) -> bool:
    """A resolver just created can answer a null field with no errors until it propagates."""
    if answer.status_code != 200:
        return False
    body = answer.json()
    return "errors" not in body and all(v is None for v in (body.get("data") or {}).values())


def _send(ctx, graphql_url: str, key: str, document: str, ticket: str) -> dict:
    """POST a document and return its body, retrying only while the key or resolver propagates."""
    for attempt in range(8):
        answer = requests.post(
            ctx.endpoint_url(graphql_url),
            json={"query": document, "variables": {"id": ticket}},
            headers={"x-api-key": key},
            verify=ctx.http_verify,
            timeout=30,
        )
        if answer.status_code != 401 and not _unserved(answer):
            assert answer.status_code == 200, f"HTTP {answer.status_code}: {answer.text!r}"
            return answer.json()
        time.sleep(min(2**attempt, 8))
    raise AssertionError(f"the field was still not served: HTTP {answer.status_code} {answer.text!r}")


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation", "dp:endpoint",
      "plane:data")
def run(ctx) -> None:
    """Subscription extensions called outside the handler they are documented for (a filter or an
    invalidation in a query, an undeclared subscriptionField) leave the field's answer intact.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/extensions-js.html
    """
    appsync = ctx.client("appsync")
    api = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-ext-"),
        authenticationType="API_KEY",
        tags={"sim2real": CHECK},
    )["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_unless_gone(lambda: appsync.delete_graphql_api(apiId=api_id)))

    key = appsync.create_api_key(apiId=api_id, description="sim2real extensions")["apiKey"]["id"]
    ctx.on_cleanup(_unless_gone(lambda: appsync.delete_api_key(apiId=api_id, id=key)))

    appsync.start_schema_creation(apiId=api_id, definition=_SDL.encode("utf-8"))
    _schema_active(appsync, api_id)

    appsync.create_data_source(apiId=api_id, name="desk_none", type="NONE")
    ctx.on_cleanup(_unless_gone(lambda: appsync.delete_data_source(apiId=api_id, name="desk_none")))
    for type_name, field in (("Query", "watch"), ("Query", "inspect"),
                             ("Mutation", "close"), ("Mutation", "reopen")):
        appsync.create_resolver(
            apiId=api_id,
            typeName=type_name,
            fieldName=field,
            dataSourceName="desk_none",
            runtime={"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"},
            code=_handler(field),
        )
        ctx.on_cleanup(
            _unless_gone(
                lambda t=type_name, f=field: appsync.delete_resolver(
                    apiId=api_id, typeName=t, fieldName=f
                )
            )
        )

    url = api["uris"]["GRAPHQL"]
    answers = {
        field: _send(ctx, url, key, f"{op} T($id: ID!) {{ {field}(id: $id) {{ id }} }}", f"t-{field}")
        for op, field in (("mutation", "close"), ("mutation", "reopen"),
                          ("query", "inspect"), ("query", "watch"))
    }

    assert answers["close"] == {"data": {"close": {"id": "t-close"}}}, (
        f"invalidating the declared onClose field answered {answers['close']!r}"
    )
    assert answers["reopen"] == {"data": {"reopen": {"id": "t-reopen"}}}, (
        f"invalidating the undeclared onReopen field answered {answers['reopen']!r}"
    )
    assert answers["inspect"] == {"data": {"inspect": {"id": "t-inspect"}}}, (
        f"a query handler invalidating onClose answered {answers['inspect']!r}"
    )
    assert answers["watch"] == {"data": {"watch": {"id": "t-watch"}}}, (
        f"a query handler calling setSubscriptionFilter answered {answers['watch']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
