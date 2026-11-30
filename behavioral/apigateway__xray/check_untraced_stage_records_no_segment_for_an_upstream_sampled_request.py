"""untraced-stage-records-no-segment-for-an-upstream-sampled-request."""
from __future__ import annotations

import json
import os
import ssl
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "untraced-stage-records-no-segment-for-an-upstream-sampled-request"
GROUP = "distributed-tracing"
SERVICES = ["apigateway", "xray"]

_DARK = "dark"
_LIT = "lit"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises on every error but the resource's not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_left(ctx, cap_s: float) -> float:
    """A wait's length: ``cap_s``, cut to the runner's remaining time less a margin."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 20.0))


def _fresh_trace_id() -> str:
    """A new X-Ray trace id: format version 1, the epoch second in hex, 96 random bits."""
    return f"1-{int(time.time()):08x}-{os.urandom(12).hex()}"


def _tls(ctx) -> ssl.SSLContext:
    """An SSL context honouring ``ctx.http_verify`` (a bool or a CA bundle path)."""
    verify = ctx.http_verify
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _sampled_get(ctx, url: str) -> str:
    """GET ``url`` as a caller whose upstream already sampled the request; the trace id sent."""
    trace_id = _fresh_trace_id()
    req = urllib.request.Request(
        url, method="GET", headers={"X-Amzn-Trace-Id": f"Root={trace_id};Sampled=1"})
    try:
        with urllib.request.urlopen(req, timeout=30, context=_tls(ctx)) as resp:
            status, body = resp.status, resp.read().decode()
    except urllib.error.HTTPError as exc:
        status, body = exc.code, exc.read().decode()
    assert status == 200 and '"pong"' in body, (
        f"GET {url} answered {status} {body[:200]!r}, expected 200 from the MOCK integration"
    )
    return trace_id


def _stage_segments(xray, trace_ids: list) -> dict:
    """For each of ``trace_ids`` X-Ray holds, the names of its API Gateway stage segments."""
    found, token = {}, None
    while True:
        kwargs = {"TraceIds": trace_ids}
        if token:
            kwargs["NextToken"] = token
        resp = xray.batch_get_traces(**kwargs)
        for trace in resp.get("Traces", []):
            docs = [json.loads(s["Document"]) for s in trace.get("Segments", [])]
            if docs:
                found[trace["Id"]] = sorted(
                    d.get("name", "") for d in docs if d.get("origin") == "AWS::ApiGateway::Stage")
        token = resp.get("NextToken")
        if not token:
            return found


def _build_api(ag, api_id: str) -> None:
    """GET on the root answered by MOCK, deployed to one stage with tracing off and one with it on."""
    root = next(r["id"] for r in ag.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    ag.put_method(restApiId=api_id, resourceId=root, httpMethod="GET", authorizationType="NONE")
    ag.put_integration(
        restApiId=api_id, resourceId=root, httpMethod="GET", type="MOCK",
        requestTemplates={"application/json": '{"statusCode": 200}'},
    )
    ag.put_method_response(restApiId=api_id, resourceId=root, httpMethod="GET", statusCode="200")
    ag.put_integration_response(
        restApiId=api_id, resourceId=root, httpMethod="GET", statusCode="200",
        responseTemplates={"application/json": '{"reply": "pong"}'},
    )
    dep = ag.create_deployment(restApiId=api_id, description="sim2real")["id"]
    ag.create_stage(restApiId=api_id, stageName=_DARK, deploymentId=dep, tracingEnabled=False)
    ag.create_stage(restApiId=api_id, stageName=_LIT, deploymentId=dep, tracingEnabled=True)


def _first_recorded(ctx, xray, url: str, budget_s: float) -> tuple:
    """Upstream-sampled GETs to ``url`` until X-Ray holds one: (trace id, its stage segment names)."""
    deadline = time.monotonic() + _wait_left(ctx, budget_s)
    sent: list = []
    for _ in range(12):
        sent.append(_sampled_get(ctx, url))
        pause, round_end = 1.0, time.monotonic() + 30.0
        while time.monotonic() < round_end:
            seen = _stage_segments(xray, sent[-5:])
            if seen:
                trace_id = next(iter(seen))
                return trace_id, seen[trace_id]
            time.sleep(pause)
            pause = min(pause * 2, 8.0)
        if time.monotonic() >= deadline:
            break
    raise AssertionError(f"none of {len(sent)} upstream-sampled GETs to a traced stage was recorded")


@tags("axis:negative-delivery", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A stage with tracing off records no X-Ray segment of its own for a request whose caller
    already sampled it, while a traced twin stage records the same request; enabling tracing lifts it.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/apigateway-xray.html
    """
    ag = ctx.client("apigateway")
    xray = ctx.client("xray")
    api_name = ctx.unique_name("sim2real-xsvc-")

    api_id = ag.create_rest_api(
        name=api_name, description="sim2real stage tracing", tags={"sim2real": "tracing"},
        endpointConfiguration={"types": ["REGIONAL"]},
    )["id"]
    ctx.on_cleanup(_teardown(lambda: ag.delete_rest_api(restApiId=api_id), "NotFoundException"))
    _build_api(ag, api_id)
    flags = {s: ag.get_stage(restApiId=api_id, stageName=s).get("tracingEnabled", False)
             for s in (_DARK, _LIT)}
    assert flags == {_DARK: False, _LIT: True}, f"stage tracing flags are {flags!r}"

    dark_url, lit_url = ctx.rest_api_url(api_id, _DARK), ctx.rest_api_url(api_id, _LIT)
    dark_id = _sampled_get(ctx, dark_url)
    start = time.monotonic()
    _, lit_names = _first_recorded(ctx, xray, lit_url, 180.0)
    latency = time.monotonic() - start
    assert lit_names == [f"{api_name}/{_LIT}"], (
        f"the traced stage's trace holds stage segments {lit_names!r}, expected one named API/stage"
    )

    hold_until = time.monotonic() + max(10.0, 3 * latency)
    pause, leaked = 1.0, {}
    while time.monotonic() < hold_until:
        leaked = _stage_segments(xray, [dark_id])
        if leaked:
            break
        time.sleep(pause)
        pause = min(pause * 2, 8.0)
    assert leaked == {}, (
        f"the stage with tracing off recorded the upstream-sampled request: {leaked!r}"
    )

    ag.update_stage(restApiId=api_id, stageName=_DARK, patchOperations=[
        {"op": "replace", "path": "/tracingEnabled", "value": "true"}])
    on = ag.get_stage(restApiId=api_id, stageName=_DARK).get("tracingEnabled", False)
    assert on is True, f"stage {_DARK!r} reports tracingEnabled={on!r} after enabling it"
    _, dark_names = _first_recorded(ctx, xray, dark_url, 300.0)
    assert dark_names == [f"{api_name}/{_DARK}"], (
        f"once traced, the stage's trace holds stage segments {dark_names!r}, expected one"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
