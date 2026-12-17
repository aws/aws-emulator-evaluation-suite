"""js-stash-is-scoped-to-one-field-resolver-not-its-children."""
from __future__ import annotations

import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "js-stash-is-scoped-to-one-field-resolver-not-its-children"
GROUP = "resolver-runtime"
SERVICES = ["appsync"]

_SDL = """
type Leaf {
  parentStash: String
  fromSource: String
  ownStash: String
}
type Node {
  mark: String
  leaf: Leaf
}
type Query {
  node(tag: String!): Node
}
schema { query: Query }
"""

# The parent writes the stash in request and reads it back in response.
_PARENT = """export function request(ctx) {
  ctx.stash.tag = ctx.args.tag;
  return { payload: null };
}
export function response(ctx) {
  return { mark: 'p-' + ctx.stash.tag };
}
"""

# The child reports what it sees of the parent's stash, its source, and its own stash entry.
_CHILD = """export function request(ctx) {
  ctx.stash.own = 'c-' + ctx.source.mark;
  return { payload: null };
}
export function response(ctx) {
  const inherited = ctx.stash.tag === undefined ? null : ctx.stash.tag;
  return { parentStash: inherited, fromSource: ctx.source.mark, ownStash: ctx.stash.own };
}
"""

_RUNTIME = {"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"}
_QUERY = "query N($t: String!) { node(tag: $t) { mark leaf { parentStash fromSource ownStash } } }"


def _gone_ok(undo):
    """Cleanup that accepts NotFoundException as already deleted and raises anything else."""

    def _go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFoundException":
                raise

    return _go


def _schema_ready(appsync, api_id: str, budget_s: float = 120.0) -> None:
    end = time.monotonic() + budget_s
    while True:
        state = appsync.get_schema_creation_status(apiId=api_id)
        if state["status"] in ("SUCCESS", "ACTIVE"):
            return
        assert state["status"] != "FAILED", f"schema refused: {state.get('details')!r}"
        assert time.monotonic() < end, f"schema still {state['status']!r} after {budget_s}s"
        time.sleep(1.5)


def _tree(ctx, url: str, key: str, tag: str, budget_s: float = 90.0) -> dict:
    """The resolved node for ``tag`` once both the parent and the child resolver serve."""
    end = time.monotonic() + budget_s
    while True:
        resp = requests.post(
            url,
            json={"query": _QUERY, "variables": {"t": tag}},
            headers={"x-api-key": key},
            verify=ctx.http_verify,
            timeout=20,
        )
        if resp.status_code != 401:
            assert resp.status_code == 200, f"POST /graphql gave {resp.status_code}: {resp.text[:300]!r}"
            body = resp.json()
            assert not body.get("errors"), f"the query raised errors: {body['errors']!r}"
            node = (body.get("data") or {}).get("node")
            if node is not None and node.get("leaf") is not None:
                return node
        assert time.monotonic() < end, f"no full answer within {budget_s}s: {resp.text[:300]!r}"
        time.sleep(2.0)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """ctx.stash carries a value from a unit resolver's request handler to its own response handler,
    but a nested field's resolver starts with an empty stash and sees the parent only via ctx.source.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/resolver-context-reference-js.html
    """
    appsync = ctx.client("appsync")
    api = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-stashscope-"),
        authenticationType="API_KEY",
        tags={"sim2real": CHECK},
    )["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_gone_ok(lambda: appsync.delete_graphql_api(apiId=api_id)))

    key = appsync.create_api_key(apiId=api_id)["apiKey"]["id"]
    appsync.start_schema_creation(apiId=api_id, definition=_SDL.encode())
    _schema_ready(appsync, api_id)
    appsync.create_data_source(apiId=api_id, name="localonly", type="NONE")
    for type_name, field, code in (("Query", "node", _PARENT), ("Node", "leaf", _CHILD)):
        appsync.create_resolver(
            apiId=api_id, typeName=type_name, fieldName=field,
            dataSourceName="localonly", runtime=_RUNTIME, code=code,
        )

    tag = ctx.unique_name("tag").replace("-", "")
    node = _tree(ctx, ctx.endpoint_url(api["uris"]["GRAPHQL"]), key, tag)
    assert node["mark"] == f"p-{tag}", (
        f"the parent's response handler read {node['mark']!r} from its stash, want 'p-{tag}'"
    )
    leaf = node["leaf"]
    assert leaf["parentStash"] is None, (
        f"the child resolver saw the parent's stash entry {leaf['parentStash']!r}, want null"
    )
    assert leaf["fromSource"] == f"p-{tag}", f"ctx.source.mark was {leaf['fromSource']!r}"
    assert leaf["ownStash"] == f"c-p-{tag}", f"the child's own stash entry was {leaf['ownStash']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
