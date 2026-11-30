"""resolver-env-loses-key-dropped-by-replacing-put."""
from __future__ import annotations

import json
import time
import urllib.error
import urllib.request

from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "resolver-env-loses-key-dropped-by-replacing-put"
GROUP = "environment-variables"
SERVICES = ["appsync"]

_SDL = "type Query { settings: String }\nschema { query: Query }\n"
_HANDLER = """
export function request(ctx) {
  return { payload: null };
}
export function response(ctx) {
  const seen = {};
  for (const name of ['REGION_LABEL', 'COLOUR', 'SHAPE']) {
    seen[name] = ctx.env[name] === undefined ? '<unset>' : ctx.env[name];
  }
  return JSON.stringify(seen);
}
"""
_BODY = json.dumps({"query": "{ settings }"}).encode("utf-8")


def _teardown(undo, *not_found):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _ask(ctx, published):
    """One IAM-signed GraphQL POST to the API's published URL -> (status, parsed body)."""
    env = ctx.subprocess_env()
    access = env.get("AWS_ACCESS_KEY_ID")
    assert access, "the check has no signing keys, so it cannot send the IAM-authorized query"
    creds = Credentials(access, env["AWS_SECRET_ACCESS_KEY"], env.get("AWS_SESSION_TOKEN"))
    url = ctx.endpoint_url(published)
    unsigned = AWSRequest(method="POST", url=url, data=_BODY,
                          headers={"Content-Type": "application/json"})
    SigV4Auth(creds, "appsync", ctx.region).add_auth(unsigned)
    req = urllib.request.Request(url, data=_BODY, method="POST", headers=dict(unsigned.headers))
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            return resp.status, json.loads(resp.read() or b"{}")
    except urllib.error.HTTPError as exc:
        return exc.code, {"raw": exc.read().decode("utf-8", "replace")[:300]}


def _wait_for(ctx, published, want, *, budget_s=60.0):
    """Query until the resolver reports exactly ``want``; raise naming the last report."""
    deadline = time.monotonic() + budget_s
    while True:
        status, body = _ask(ctx, published)
        text = (body.get("data") or {}).get("settings") if status == 200 else None
        report = json.loads(text) if isinstance(text, str) else None
        if report == want:
            return
        if time.monotonic() > deadline:
            raise AssertionError(
                f"the resolver reported {report!r} (HTTP {status}), expected {want!r}; "
                f"errors={str(body.get('errors') or body)[:150]}"
            )
        time.sleep(3)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """Each environment-variable put replaces the whole map, and resolvers follow it: a key left
    out of the second put reads as undefined in ctx.env, a changed key serves its new value.
    """
    appsync = ctx.client("appsync")
    api = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-envswap-"), authenticationType="AWS_IAM",
        tags={"sim2real": CHECK},
    )["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_teardown(lambda: appsync.delete_graphql_api(apiId=api_id),
                             "NotFoundException"))
    published = api["uris"]["GRAPHQL"]

    appsync.start_schema_creation(apiId=api_id, definition=_SDL.encode("utf-8"))
    give_up = time.monotonic() + 120
    while True:
        status = appsync.get_schema_creation_status(apiId=api_id)
        if status["status"] in ("SUCCESS", "ACTIVE"):
            break
        assert status["status"] != "FAILED", f"the schema was refused: {status.get('details')!r}"
        assert time.monotonic() < give_up, f"schema is {status['status']!r} after 120 s"
        time.sleep(2)
    appsync.create_data_source(apiId=api_id, name="local", type="NONE")
    appsync.create_resolver(
        apiId=api_id, typeName="Query", fieldName="settings", dataSourceName="local",
        runtime={"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"}, code=_HANDLER,
    )

    first = {"REGION_LABEL": ctx.region, "COLOUR": "teal"}
    appsync.put_graphql_api_environment_variables(apiId=api_id, environmentVariables=first)
    _wait_for(ctx, published, {"REGION_LABEL": ctx.region, "COLOUR": "teal", "SHAPE": "<unset>"})

    second = {"COLOUR": "amber", "SHAPE": "hexagon"}
    echoed = appsync.put_graphql_api_environment_variables(
        apiId=api_id, environmentVariables=second
    )["environmentVariables"]
    assert echoed == second, f"the replacing put echoed {echoed!r}, expected {second!r}"
    _wait_for(ctx, published, {"REGION_LABEL": "<unset>", "COLOUR": "amber", "SHAPE": "hexagon"})

    stored = appsync.get_graphql_api_environment_variables(apiId=api_id)["environmentVariables"]
    assert stored == second, f"GetGraphqlApiEnvironmentVariables holds {stored!r}, not {second!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
