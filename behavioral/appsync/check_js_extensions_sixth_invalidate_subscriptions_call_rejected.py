"""js-extensions-sixth-invalidate-subscriptions-call-rejected."""
from __future__ import annotations

import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "js-extensions-sixth-invalidate-subscriptions-call-rejected"
GROUP = "resolver-runtime"
SERVICES = ["appsync"]

_SDL = """
type Query {
  ping: String
}

type Mutation {
  revoke(slots: [Int!]!, tag: String!): String
}

type Subscription {
  onRevoke: String @aws_subscribe(mutations: ["revoke"])
}

schema {
  query: Query
  mutation: Mutation
  subscription: Subscription
}
"""

_RUNTIME = {"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"}

# Each call names a distinct payload, so every call counts as a unique invalidation.
_CODE = """import { extensions } from '@aws-appsync/utils';
export function request(ctx) {
  return { payload: null };
}
export function response(ctx) {
  for (const slot of ctx.args.slots) {
    extensions.invalidateSubscriptions({
      subscriptionField: 'onRevoke',
      payload: { slot: slot },
    });
  }
  return ctx.args.tag;
}
"""

_MUTATION = "mutation R($slots: [Int!]!, $tag: String!) { revoke(slots: $slots, tag: $tag) }"


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _await_schema(appsync, api_id: str, budget_s: float = 120.0) -> None:
    deadline = time.monotonic() + budget_s
    while True:
        state = appsync.get_schema_creation_status(apiId=api_id)
        if state["status"] in ("SUCCESS", "ACTIVE"):
            return
        if state["status"] == "FAILED":
            raise AssertionError(f"schema was refused: {state.get('details')!r}")
        if time.monotonic() > deadline:
            raise AssertionError(f"schema still {state['status']!r} after {budget_s}s")
        time.sleep(2.0)


def _revoke(ctx, url: str, key: str, calls: int, tag: str) -> dict:
    resp = requests.post(
        url,
        json={"query": _MUTATION, "variables": {"slots": list(range(calls)), "tag": tag}},
        headers={"x-api-key": key},
        verify=ctx.http_verify,
        timeout=20,
    )
    assert resp.status_code == 200, f"POST answered {resp.status_code}: {resp.text[:300]!r}"
    return resp.json()


def _until_served(ctx, url: str, key: str, calls: int, tag: str, budget_s: float = 90.0) -> dict:
    """The first answer carrying the tag, while the new resolver starts serving."""
    deadline = time.monotonic() + budget_s
    while True:
        body = _revoke(ctx, url, key, calls, tag)
        if (body.get("data") or {}).get("revoke") == tag:
            return body
        if time.monotonic() > deadline:
            raise AssertionError(f"revoke never answered with its tag: {body!r}")
        time.sleep(2.0)


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A mutation response handler may make five unique extensions.invalidateSubscriptions calls;
    a sixth turns the field into a GraphQL error with a null value.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/extensions-js.html
    """
    appsync = ctx.client("appsync")
    api = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-invalidate-"),
        authenticationType="API_KEY",
        tags={"sim2real": CHECK},
    )["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_teardown(lambda: appsync.delete_graphql_api(apiId=api_id), "NotFoundException"))

    key = appsync.create_api_key(apiId=api_id)["apiKey"]["id"]
    appsync.start_schema_creation(apiId=api_id, definition=_SDL.encode())
    _await_schema(appsync, api_id)
    appsync.create_data_source(apiId=api_id, name="passthrough", type="NONE")
    appsync.create_resolver(
        apiId=api_id,
        typeName="Mutation",
        fieldName="revoke",
        dataSourceName="passthrough",
        runtime=_RUNTIME,
        code=_CODE,
    )
    url = ctx.endpoint_url(api["uris"]["GRAPHQL"])

    at_limit = _until_served(ctx, url, key, 5, "five")
    assert "errors" not in at_limit, f"five calls returned errors {at_limit.get('errors')!r}"

    over = _revoke(ctx, url, key, 6, "six")
    assert over.get("data") == {"revoke": None}, f"six calls still resolved the field: {over!r}"
    errors = over.get("errors") or []
    assert len(errors) == 1, f"expected one error for six calls, got {errors!r}"
    got = (errors[0].get("errorType"), errors[0].get("message"))
    assert got == (None, "Only 5 subscription invalidations are allowed per request."), (
        f"six calls gave {got!r}"
    )
    assert errors[0].get("path") == ["revoke"], f"the error path was {errors[0].get('path')!r}"

    again = _revoke(ctx, url, key, 5, "five-again")
    assert again == {"data": {"revoke": "five-again"}}, f"five calls after the refusal gave {again!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
