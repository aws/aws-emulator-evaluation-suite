"""xray-enabled-api-records-caller-trace-with-resolver-subsegment."""
from __future__ import annotations

import json
import os
import re
import ssl
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "xray-enabled-api-records-caller-trace-with-resolver-subsegment"
GROUP = "tracing"
SERVICES = ["appsync", "xray"]

_SCHEMA = b"type Query { greeting: String }\nschema { query: Query }\n"
_REQUEST = '{"version": "2018-05-29", "payload": "hello from a local resolver"}'


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises unless the error is one of ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _traced_api(ctx, sync) -> tuple[dict, str]:
    """A tracing-enabled API whose one field resolves locally, and an API key for it."""
    api = sync.create_graphql_api(name=ctx.unique_name("sim2real-xsvc-traced-"),
                                  authenticationType="API_KEY", xrayEnabled=True,
                                  tags={"sim2real": CHECK})["graphqlApi"]
    ctx.on_cleanup(_teardown(lambda a=api["apiId"]: sync.delete_graphql_api(apiId=a),
                             "NotFoundException"))
    api_id = api["apiId"]
    assert re.fullmatch(r"[a-z0-9]{26}", api_id), f"CreateGraphqlApi apiId {api_id!r}"
    assert re.fullmatch(
        rf"arn:[^:]+:appsync:{re.escape(ctx.region)}:{ctx.account}:apis/{api_id}", api["arn"]
    ), f"CreateGraphqlApi arn {api['arn']!r} is not this API's ARN"
    sync.start_schema_creation(apiId=api_id, definition=_SCHEMA)
    deadline = time.monotonic() + 60
    while (status := sync.get_schema_creation_status(apiId=api_id)["status"]) != "SUCCESS":
        assert status != "FAILED", "schema creation failed"
        assert time.monotonic() < deadline, f"schema creation still {status!r}"
        time.sleep(1)
    sync.create_data_source(apiId=api_id, name="local", type="NONE")
    sync.create_resolver(apiId=api_id, typeName="Query", fieldName="greeting",
                         dataSourceName="local", requestMappingTemplate=_REQUEST,
                         responseMappingTemplate="$util.toJson($context.result)")
    key = sync.create_api_key(apiId=api_id)["apiKey"]["id"]
    assert re.fullmatch(r"da2-[a-z0-9]{26}", key), "CreateApiKey id is not of the da2- form"
    return api, key


def _query(url: str, key: str, root: str, verify):
    """POST ``{ greeting }`` carrying an upstream trace header; (status, body, headers)."""
    headers = {"Content-Type": "application/json", "x-api-key": key,
               "X-Amzn-Trace-Id": f"Root={root};Sampled=1"}
    req = urllib.request.Request(url, data=json.dumps({"query": "{ greeting }"}).encode(),
                                 headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=30, context=verify) as resp:
            return resp.status, json.loads(resp.read()), resp.headers
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read()[:300], exc.headers


def _ssl_context(verify):
    """The TLS trust ``ctx.http_verify`` names: False unverified, a path that CA bundle."""
    if verify is False:
        return ssl._create_unverified_context()
    if isinstance(verify, str):
        return ssl.create_default_context(cafile=verify)
    return ssl.create_default_context()


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A query to a tracing-enabled API joins the caller's trace: X-Ray holds an AppSync segment
    under the sent root naming the API, the operation and the resolver that ran.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/x-ray-tracing.html
    """
    sync, xray = ctx.client("appsync"), ctx.client("xray")
    api, key = _traced_api(ctx, sync)
    url = ctx.endpoint_url(api["uris"]["GRAPHQL"])
    root = f"1-{int(time.time()):08x}-{os.urandom(12).hex()}"

    status, body, headers = _query(url, key, root, _ssl_context(ctx.http_verify))
    assert status == 200, f"query answered {status}: {body!r}"
    assert body == {"data": {"greeting": "hello from a local resolver"}}, f"body {body!r}"
    echoed = headers.get("X-Amzn-Trace-Id")
    assert echoed == f"Root={root}", f"response trace header {echoed!r}, expected the sent root"

    deadline = time.monotonic() + 120
    while True:
        traces = xray.batch_get_traces(TraceIds=[root])["Traces"]
        if traces and traces[0]["Segments"]:
            break
        assert time.monotonic() < deadline, f"no trace under the sent root after 120s: {traces!r}"
        time.sleep(2)
    docs = [json.loads(s["Document"]) for s in traces[0]["Segments"]]
    mine = [d for d in docs if d.get("origin") == "AWS::AppSync::GraphQLAPI"]
    assert len(mine) == 1, f"{len(mine)} AppSync segments under the root; origins " \
        f"{[d.get('origin') for d in docs]!r}"
    seg = mine[0]
    assert seg["trace_id"] == root, f"segment trace_id {seg.get('trace_id')!r} != sent root"
    assert seg["name"] == api["name"], f"segment name {seg.get('name')!r} != API name"
    assert seg["resource_arn"] == api["arn"], "segment resource_arn is not the API's ARN"
    app_sync = seg["aws"]["app_sync"]
    assert app_sync["graphql_api_id"] == api["apiId"], "segment names another API id"
    assert app_sync["operation"] == "QUERY", f"operation {app_sync.get('operation')!r}"
    assert app_sync["request_id"] == headers.get("x-amzn-RequestId"), (
        "segment request_id differs from the response's x-amzn-RequestId"
    )
    assert seg["http"]["response"]["status"] == 200, f"http {seg.get('http')!r}"

    resolver = [s for s in seg.get("subsegments", []) if s.get("name") == "Query.greeting"]
    assert len(resolver) == 1, (
        f"resolver subsegments {[s.get('name') for s in seg.get('subsegments', [])]!r}"
    )
    detail = resolver[0]["aws"]["app_sync"]
    want = {"type_name": "Query", "field_name": "greeting", "resolver_type": "UNIT",
            "resolver_datasource_type": "NONE", "resolver_datasource_name": "local"}
    assert {k: detail.get(k) for k in want} == want, f"resolver subsegment {detail!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
