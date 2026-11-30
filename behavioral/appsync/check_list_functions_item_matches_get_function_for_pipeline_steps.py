"""list-functions-item-matches-get-function-for-pipeline-steps."""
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

CHECK = "list-functions-item-matches-get-function-for-pipeline-steps"
GROUP = "functions"
SERVICES = ["appsync"]

_SDL = "type Query { tagWord(word: String!): String }"

_JS_STEP = """
export function request(ctx) {
  return { payload: ctx.args.word + ":first" };
}
export function response(ctx) {
  return ctx.result;
}
"""

_VTL_REQUEST = '{"version": "2018-05-29", "payload": $util.toJson("${ctx.prev.result}:second")}'
_VTL_RESPONSE = "$util.toJson($ctx.result)"

_PIPELINE_CODE = """
export function request(ctx) {
  return {};
}
export function response(ctx) {
  return ctx.prev.result;
}
"""


def _gone_ok(undo, *gone_codes):
    """Cleanup callable for ``undo`` that tolerates only the given not-found codes."""

    def wrapped():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return wrapped


def _post_graphql(ctx, url, query, variables):
    """Send one SigV4-signed GraphQL POST; return (status, decoded body)."""
    env = ctx.subprocess_env()
    akid = env.get("AWS_ACCESS_KEY_ID")
    assert akid, "ctx.subprocess_env() exposes no access key to sign the GraphQL request with"
    creds = Credentials(akid, env["AWS_SECRET_ACCESS_KEY"], env.get("AWS_SESSION_TOKEN"))
    payload = json.dumps({"query": query, "variables": variables}).encode()
    dial = ctx.endpoint_url(url)
    aws_req = AWSRequest(method="POST", url=dial, data=payload,
                         headers={"Content-Type": "application/json"})
    SigV4Auth(creds, "appsync", ctx.region).add_auth(aws_req)
    req = urllib.request.Request(dial, data=payload, method="POST", headers=dict(aws_req.headers))
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            return resp.status, json.loads(resp.read() or b"{}")
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read() or b"{}")


def _listed(appsync, api_id):
    """Every function ListFunctions returns for the API, keyed by functionId, across pages."""
    found = {}
    for page in appsync.get_paginator("list_functions").paginate(apiId=api_id):
        for fn in page["functions"]:
            found[fn["functionId"]] = fn
    return found


@tags("axis:happy-path", "cap:c3", "concern:representation", "concern:data-plane",
      "dp:endpoint", "plane:control", "plane:data")
def run(ctx) -> None:
    """A JavaScript and a VTL function run in pipeline order behind one field, and the ListFunctions
    entry for each is member for member the same configuration GetFunction returns.
    """
    appsync = ctx.client("appsync")
    api = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-fnlist-"), authenticationType="AWS_IAM",
        tags={"sim2real": CHECK},
    )["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_gone_ok(lambda: appsync.delete_graphql_api(apiId=api_id), "NotFoundException"))

    appsync.start_schema_creation(apiId=api_id, definition=_SDL.encode())
    for attempt in range(20):
        status = appsync.get_schema_creation_status(apiId=api_id)["status"]
        if status in ("SUCCESS", "FAILED"):
            break
        time.sleep(min(2 ** attempt, 10))
    assert status == "SUCCESS", f"the schema ended in status {status!r}"

    appsync.create_data_source(apiId=api_id, name="passthrough", type="NONE")
    js_fn = appsync.create_function(
        apiId=api_id, name="firstStep", description="appends the first marker",
        dataSourceName="passthrough", runtime={"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"},
        code=_JS_STEP,
    )["functionConfiguration"]
    vtl_fn = appsync.create_function(
        apiId=api_id, name="secondStep", description="appends the second marker",
        dataSourceName="passthrough", functionVersion="2018-05-29",
        requestMappingTemplate=_VTL_REQUEST, responseMappingTemplate=_VTL_RESPONSE,
    )["functionConfiguration"]
    appsync.create_resolver(
        apiId=api_id, typeName="Query", fieldName="tagWord", kind="PIPELINE",
        pipelineConfig={"functions": [js_fn["functionId"], vtl_fn["functionId"]]},
        runtime={"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"}, code=_PIPELINE_CODE,
    )

    answer = None
    for attempt in range(8):
        answer = _post_graphql(ctx, api["uris"]["GRAPHQL"],
                               "query T($w: String!) { tagWord(word: $w) }", {"w": "plum"})
        assert answer[0] < 500, f"the GraphQL endpoint answered a server error: {answer!r}"
        if answer[0] == 200 and "errors" not in answer[1]:
            break
        time.sleep(min(2 ** attempt, 10))
    assert answer == (200, {"data": {"tagWord": "plum:first:second"}}), (
        f"the pipeline answered {answer!r}, expected the JS step then the VTL step applied in order")

    want_ids = {js_fn["functionId"], vtl_fn["functionId"]}
    listed = {}
    for attempt in range(8):
        listed = _listed(appsync, api_id)
        if want_ids <= set(listed):
            break
        time.sleep(min(2 ** attempt, 10))
    assert want_ids <= set(listed), (
        f"ListFunctions holds {len(listed)} function(s) and is missing "
        f"{len(want_ids - set(listed))} of the two created")

    for created in (js_fn, vtl_fn):
        got = appsync.get_function(apiId=api_id, functionId=created["functionId"])
        single = got["functionConfiguration"]
        item = listed[created["functionId"]]
        differing = sorted(k for k in set(single) | set(item) if single.get(k) != item.get(k))
        assert differing == [], (
            f"function {created['name']!r}: ListFunctions and GetFunction differ on {differing!r}: "
            f"list={ {k: item.get(k) for k in differing}!r} get={ {k: single.get(k) for k in differing}!r}")
        assert single["name"] == created["name"] and single["dataSourceName"] == "passthrough", (
            f"GetFunction returned name {single['name']!r} on {single['dataSourceName']!r}")
    assert listed[js_fn["functionId"]]["code"] == _JS_STEP, "the listed JS function lost its code"
    assert listed[js_fn["functionId"]]["runtime"] == {"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"}, (
        f"the listed JS runtime is {listed[js_fn['functionId']].get('runtime')!r}")
    vtl_item = listed[vtl_fn["functionId"]]
    assert (vtl_item["requestMappingTemplate"], vtl_item["responseMappingTemplate"]) == (
        _VTL_REQUEST, _VTL_RESPONSE), f"the listed VTL templates are {vtl_item!r}"
    assert vtl_item["functionVersion"] == "2018-05-29", (
        f"the listed VTL functionVersion is {vtl_item.get('functionVersion')!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
