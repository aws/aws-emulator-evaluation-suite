"""resource-path-in-another-letter-case-rejected-as-unmatched."""
from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "resource-path-in-another-letter-case-rejected-as-unmatched"
GROUP = "routing"
SERVICES = ["apigateway"]

_STAGE = "edge"
_UNMATCHED = {"message": "Missing Authentication Token"}


def _teardown(undo, *not_found: str):
    """Cleanup that runs ``undo()``; it returns quietly only on the given not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _ssl_context(verify):
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _fetch(ctx, url: str):
    """(status, parsed JSON body or raw text) of a GET; status None when no answer came back."""
    try:
        with urllib.request.urlopen(url, timeout=20, context=_ssl_context(ctx.http_verify)) as resp:
            status, text = resp.status, resp.read().decode()
    except urllib.error.HTTPError as exc:
        status, text = exc.code, exc.read().decode()
    except OSError:
        return None, ""
    try:
        return status, json.loads(text)
    except ValueError:
        return status, text


def _until(ctx, url: str, want, budget_s: float = 150.0):
    """Re-send a GET until it answers ``want`` (status, body); raise quoting the last answer."""
    left = ctx.time_left()
    deadline = time.monotonic() + (budget_s if left is None else max(10.0, min(budget_s, left - 60.0)))
    while True:
        got = _fetch(ctx, url)
        if got == want:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"GET {url} never answered {want!r}; last answer {got!r}")
        time.sleep(2)


def _static_get(ag, api_id: str, resource_id: str, label: str) -> None:
    """GET on ``resource_id`` answering 200 {"route": label, "path": <resource path>} over MOCK."""
    ag.put_method(restApiId=api_id, resourceId=resource_id, httpMethod="GET", authorizationType="NONE")
    ag.put_integration(restApiId=api_id, resourceId=resource_id, httpMethod="GET", type="MOCK",
                       requestTemplates={"application/json": '{"statusCode": 200}'})
    ag.put_method_response(restApiId=api_id, resourceId=resource_id, httpMethod="GET", statusCode="200")
    ag.put_integration_response(
        restApiId=api_id, resourceId=resource_id, httpMethod="GET", statusCode="200",
        responseTemplates={"application/json": '{"route": "%s", "path": "$context.resourcePath"}' % label},
    )


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:endpoint",
      "plane:data")
def run(ctx) -> None:
    """Resource paths match case-sensitively: /Reports and /REPORTS get the 403 unmatched-route
    answer while /reports serves, and a /Reports resource added beside it routes on its own.
    """
    ag = ctx.client("apigateway")
    api_id = ag.create_rest_api(
        name=ctx.unique_name("sim2real-path-case-"),
        endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK},
    )["id"]
    ctx.on_cleanup(_teardown(lambda a=api_id: ag.delete_rest_api(restApiId=a), "NotFoundException"))

    roots = [r["id"] for r in ag.get_resources(restApiId=api_id)["items"] if r["path"] == "/"]
    assert len(roots) == 1, f"a new REST API listed {len(roots)} root resources"
    lower = ag.create_resource(restApiId=api_id, parentId=roots[0], pathPart="reports")["id"]
    _static_get(ag, api_id, lower, "lower")
    ag.create_deployment(restApiId=api_id, stageName=_STAGE)
    base = ctx.api_url(api_id, _STAGE)

    _until(ctx, f"{base}/reports", (200, {"route": "lower", "path": "/reports"}))
    for variant in ("Reports", "REPORTS"):
        got = _fetch(ctx, f"{base}/{variant}")
        assert got == (403, _UNMATCHED), f"GET /{variant} answered {got!r}, expected 403 {_UNMATCHED!r}"

    # A resource differing only in case is a separate resource with its own method.
    upper = ag.create_resource(restApiId=api_id, parentId=roots[0], pathPart="Reports")
    assert upper["path"] == "/Reports", f"the capitalised resource read path {upper['path']!r}"
    _static_get(ag, api_id, upper["id"], "upper")
    ag.create_deployment(restApiId=api_id, stageName=_STAGE)

    _until(ctx, f"{base}/Reports", (200, {"route": "upper", "path": "/Reports"}))
    got = _fetch(ctx, f"{base}/reports")
    assert got == (200, {"route": "lower", "path": "/reports"}), f"GET /reports then answered {got!r}"
    got = _fetch(ctx, f"{base}/REPORTS")
    assert got == (403, _UNMATCHED), f"GET /REPORTS then answered {got!r}, expected 403 {_UNMATCHED!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
