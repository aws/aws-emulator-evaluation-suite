"""vtl-pipeline-append-errors-accumulate-beside-returned-data."""
from __future__ import annotations

import json
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "vtl-pipeline-append-errors-accumulate-beside-returned-data"
GROUP = "resolver-errors"
SERVICES = ["appsync"]

SDL = """
type Audit {
  label: String
  stages: [String]
}

type Query {
  audit(label: String!, warn: Boolean!): Audit
}
"""

# Each stage appends its own entry when asked, then still returns its stage marker.
STAGE_REQUEST = '{"version": "2018-05-29", "payload": {}}'
STAGE_ONE_RESPONSE = (
    '#if($ctx.args.warn)$util.appendError("first stage flagged $ctx.args.label", "FirstStageNotice")#end'
    '$util.toJson(["first"])'
)
STAGE_TWO_RESPONSE = (
    '#if($ctx.args.warn)$util.appendError("second stage flagged $ctx.args.label", "SecondStageNotice")#end'
    '#set($stages = $ctx.prev.result)$util.qr($stages.add("second"))$util.toJson($stages)'
)
BEFORE = "{}"
AFTER = '$util.toJson({"label": $ctx.args.label, "stages": $ctx.prev.result})'

QUERY = (
    'query { flagged: audit(label: "north", warn: true) { label stages } '
    'quiet: audit(label: "south", warn: false) { label stages } }'
)


def _teardown(undo, *not_found):
    """A cleanup running ``undo()`` that returns only on the resource's not-found codes."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _graphql(ctx, url, key, query):
    """POST one GraphQL query with the API key; returns (status, body)."""
    target, extra = ctx.endpoint_route(url)
    req = urllib.request.Request(
        target,
        data=json.dumps({"query": query}).encode(),
        method="POST",
        headers={"Content-Type": "application/json", "x-api-key": key, **extra},
    )
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            return resp.status, json.loads(resp.read() or b"{}")
    except urllib.error.HTTPError as exc:
        raw = exc.read()
        try:
            return exc.code, json.loads(raw or b"{}")
        except ValueError:
            return exc.code, {"raw": raw.decode("utf-8", "replace")}


def _schema_ready(appsync, api_id):
    """Polls the schema build to its terminal state and requires SUCCESS."""
    deadline = time.monotonic() + 120
    while True:
        st = appsync.get_schema_creation_status(apiId=api_id)
        if st["status"] in ("SUCCESS", "FAILED"):
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"schema build did not finish in 120 s: {st!r}")
        time.sleep(2)
    assert st["status"] == "SUCCESS", f"schema build ended {st['status']!r}: {st.get('details')!r}"


def _first_answer(ctx, url, key):
    """Sends the query until the new API key is accepted; returns the first 200 answer."""
    last = None
    for attempt in range(10):
        last = _graphql(ctx, url, key, QUERY)
        if last[0] == 200 and isinstance(last[1].get("data"), dict):
            return last
        time.sleep(min(2 ** attempt, 15))
    raise AssertionError(f"the GraphQL endpoint never answered the query: {last!r}")


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """$util.appendError in two VTL pipeline functions leaves the pipeline running: the field keeps
    the data both stages built and carries both entries, while an alias that appends nothing has none.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/resolver-mapping-template-reference-overview.html
    """
    appsync = ctx.client("appsync")
    api = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-pipe-append-"),
        authenticationType="API_KEY",
        tags={"sim2real": CHECK},
    )["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(
        _teardown(lambda a=api_id: appsync.delete_graphql_api(apiId=a), "NotFoundException")
    )
    url = api["uris"]["GRAPHQL"]

    appsync.start_schema_creation(apiId=api_id, definition=SDL.encode())
    _schema_ready(appsync, api_id)

    appsync.create_data_source(apiId=api_id, name="Local", type="NONE")
    fn_ids = []
    for name, response in (("FirstStage", STAGE_ONE_RESPONSE), ("SecondStage", STAGE_TWO_RESPONSE)):
        fn = appsync.create_function(
            apiId=api_id,
            name=name,
            dataSourceName="Local",
            functionVersion="2018-05-29",
            requestMappingTemplate=STAGE_REQUEST,
            responseMappingTemplate=response,
        )["functionConfiguration"]
        fn_ids.append(fn["functionId"])
    appsync.create_resolver(
        apiId=api_id,
        typeName="Query",
        fieldName="audit",
        kind="PIPELINE",
        pipelineConfig={"functions": fn_ids},
        requestMappingTemplate=BEFORE,
        responseMappingTemplate=AFTER,
    )

    key = appsync.create_api_key(apiId=api_id, description="sim2real pipeline append")["apiKey"]["id"]
    ctx.on_cleanup(
        _teardown(lambda a=api_id, k=key: appsync.delete_api_key(apiId=a, id=k), "NotFoundException")
    )

    status, body = _first_answer(ctx, url, key)
    assert status == 200, f"appended errors must not fail the request: HTTP {status!r} {body!r}"
    data = body["data"]
    assert data.get("flagged") == {"label": "north", "stages": ["first", "second"]}, (
        f"the flagged field must keep the data both stages built, got {data.get('flagged')!r}"
    )
    assert data.get("quiet") == {"label": "south", "stages": ["first", "second"]}, (
        f"the quiet alias must resolve the same way, got {data.get('quiet')!r}"
    )

    errors = body.get("errors")
    assert isinstance(errors, list), f"two appended entries were expected, got errors={errors!r}"
    seen = sorted((e.get("path"), e.get("errorType"), e.get("message")) for e in errors)
    want = sorted([
        (["flagged"], "FirstStageNotice", "first stage flagged north"),
        (["flagged"], "SecondStageNotice", "second stage flagged north"),
    ])
    assert seen == want, f"errors must hold one entry per appending stage on 'flagged': {seen!r}"
    assert not [e for e in errors if e.get("path") == ["quiet"]], (
        f"the alias that appended nothing must carry no entry: {errors!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
