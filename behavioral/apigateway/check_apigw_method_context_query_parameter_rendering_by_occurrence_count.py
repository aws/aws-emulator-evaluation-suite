"""apigw-method-context-query-parameter-rendering-by-occurrence-count."""
from __future__ import annotations

import json
import random
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "apigw-method-context-query-parameter-rendering-by-occurrence-count"
GROUP = "parameter-mapping"
SERVICES = ["apigateway"]

_THROTTLED = ("TooManyRequestsException", "Too Many Requests")
_PARAM = "tag"


def _error_pair(exc: ClientError) -> tuple[str | None, str | None]:
    err = exc.response.get("Error", {})
    return err.get("Code"), err.get("Message")


def _expected_body(last: str, occurrences: list) -> str:
    """The exact client body the integration response template renders for ``last``/``occurrences``."""
    items = ",".join(f'"{v}"' for v in occurrences)
    return f'{{\n  "last": "{last}",\n  "occurrences": [{items}]\n}}'


def _retry_throttled(fn, *, attempts: int = 10):
    """Call fn(), retrying only the control plane's own throttle with jittered backoff."""
    for attempt in range(attempts):
        try:
            return fn()
        except ClientError as exc:
            if _error_pair(exc) != _THROTTLED or attempt == attempts - 1:
                raise
            time.sleep(min(4.0, 0.2 * (2 ** attempt)) + random.uniform(0, 0.2))


def _delete_rest_api_quota_aware(ag, api_id: str, *, budget_s: float = 320.0) -> None:
    """DeleteRestApi is quota'd per account; retry its own throttle across the window."""
    deadline = time.monotonic() + budget_s
    delay = 5.0
    while True:
        try:
            ag.delete_rest_api(restApiId=api_id)
            return
        except ClientError as exc:
            if _error_pair(exc) != _THROTTLED or time.monotonic() >= deadline:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 30.0)


def _root_id(ag, api_id: str) -> str:
    for item in ag.get_resources(restApiId=api_id)["items"]:
        if item.get("path") == "/":
            return item["id"]
    raise AssertionError(f"root ('/') resource not found on restApiId={api_id!r}")


def _invoke_policy(ctx) -> str:
    """A resource policy admitting execute-api:Invoke only from the runner's own egress."""
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": "*",
            "Action": "execute-api:Invoke",
            "Resource": "execute-api:/*",
            "Condition": {"IpAddress": {"aws:SourceIp": ctx.ingress_cidrs()}},
        }],
    })


def _get(url: str, *, timeout: int = 20):
    """GET url; returns (status, raw response body text)."""
    try:
        with urllib.request.urlopen(url, timeout=timeout) as resp:  # noqa: S310 - fixed scheme
            return resp.status, resp.read().decode()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode()


def _budget_s(ctx, cap_s):
    """A poll's timeout: cap_s, bounded by the runner's remaining time less 5 s so the poll fails
    with its own message."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 5.0))


def _budget_spent(ctx):
    """True when the runner's remaining time, not the wait's own deadline, ended a capped wait."""
    left = ctx.time_left()
    return left is not None and left <= 6.0


def _poll(ctx, url: str, *, timeout_s: float = 150.0, interval_s: float = 4.0):
    """Re-issue the GET until it answers 200 (a fresh stage may answer 403/404 first); RAISE on
    the deadline."""
    deadline = time.monotonic() + _budget_s(ctx, timeout_s)
    last = (None, None)
    while True:
        try:
            last = _get(url)
            if last[0] == 200:
                return last
        except (urllib.error.URLError, ConnectionError) as exc:
            last = (None, repr(exc))
        if time.monotonic() >= deadline:
            if _budget_spent(ctx):
                raise TimeoutError(f"run budget ended before GET {url} answered 200; last={last!r}")
            raise AssertionError(f"GET {url} never answered 200 within {timeout_s}s; last={last!r}")
        time.sleep(interval_s)


@tags("axis:happy-path", "cap:c1", "concern:representation", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A deployed stage's MOCK integration resolves $method.request.querystring.<name> to the
    last occurrence of a repeated query parameter and $method.request.multivaluequerystring.<name>
    to every occurrence in order, rendering a single occurrence and an absent one exactly as well.
    """
    ag = ctx.client("apigateway")

    api_id = _retry_throttled(lambda: ag.create_rest_api(
        name=ctx.unique_name("sim2real-behav-apigw-"),
        description="sim2real apigw-method-context-query-parameter-rendering",
        endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK},
        policy=_invoke_policy(ctx),
    ))["id"]
    ctx.on_cleanup(lambda: _delete_rest_api_quota_aware(ag, api_id))

    resource_id = _retry_throttled(lambda: ag.create_resource(
        restApiId=api_id, parentId=_root_id(ag, api_id), pathPart="render"))["id"]

    _retry_throttled(lambda: ag.put_method(
        restApiId=api_id, resourceId=resource_id, httpMethod="GET", authorizationType="NONE",
        requestParameters={f"method.request.querystring.{_PARAM}": False}))

    _retry_throttled(lambda: ag.put_integration(
        restApiId=api_id, resourceId=resource_id, httpMethod="GET", type="MOCK",
        requestTemplates={"application/json": '{"statusCode": 200}'}))
    _retry_throttled(lambda: ag.put_method_response(
        restApiId=api_id, resourceId=resource_id, httpMethod="GET", statusCode="200"))
    # The integration response template is the only place this check reads the method context:
    # it renders the last occurrence and the full ordered list straight into the client body.
    response_template = (
        "{\n"
        '  "last": "$method.request.querystring.' + _PARAM + '",\n'
        '  "occurrences": [#foreach($v in $method.request.multivaluequerystring.' + _PARAM + ')'
        '"$util.escapeJavaScript($v)"#if($foreach.hasNext),#end#end]\n'
        "}"
    )
    _retry_throttled(lambda: ag.put_integration_response(
        restApiId=api_id, resourceId=resource_id, httpMethod="GET", statusCode="200",
        selectionPattern="", responseTemplates={"application/json": response_template}))

    stage = "s" + ctx.unique_name("")  # apigateway stage names reject hyphens
    deployment_id = _retry_throttled(lambda: ag.create_deployment(restApiId=api_id))["id"]
    _retry_throttled(lambda: ag.create_stage(
        restApiId=api_id, stageName=stage, deploymentId=deployment_id, tags={"sim2real": CHECK}))
    ctx.on_cleanup(lambda: _retry_throttled(
        lambda: ag.delete_stage(restApiId=api_id, stageName=stage)))

    base = f"{ctx.rest_api_url(api_id, stage)}/render"

    # ---- repeated: three occurrences of the same name, in a fixed order. ----
    repeated_status, repeated_body = _poll(ctx, f"{base}?{_PARAM}=first&{_PARAM}=second&{_PARAM}=third")
    assert repeated_status == 200, f"expected 200 for the repeated-parameter request, got {repeated_status}"
    expected_repeated = _expected_body("third", ["first", "second", "third"])
    assert repeated_body == expected_repeated, (
        f"expected body {expected_repeated!r}, got {repeated_body!r}"
    )

    # ---- single: exactly one occurrence renders identically through both expressions. ----
    single_status, single_body = _poll(ctx, f"{base}?{_PARAM}=only")
    assert single_status == 200, f"expected 200 for the single-parameter request, got {single_status}"
    expected_single = _expected_body("only", ["only"])
    assert single_body == expected_single, f"expected body {expected_single!r}, got {single_body!r}"

    # ---- absent: the parameter is never supplied, with a sibling parameter present instead. ----
    absent_status, absent_body = _poll(ctx, f"{base}?other=unrelated")
    assert absent_status == 200, f"expected 200 for the absent-parameter request, got {absent_status}"
    expected_absent = _expected_body("", [])
    assert absent_body == expected_absent, f"expected body {expected_absent!r}, got {absent_body!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
