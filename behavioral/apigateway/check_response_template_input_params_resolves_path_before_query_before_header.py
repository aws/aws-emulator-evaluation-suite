"""response-template-input-params-resolves-path-before-query-before-header."""
from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.request

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "response-template-input-params-resolves-path-before-query-before-header"
GROUP = "mapping-templates"
SERVICES = ["apigateway"]

# Each placeholder names one method request parameter; "k" is offered in more than one location.
_RESPONSE_TEMPLATE = (
    '{"k":"$input.params(\'k\')",'
    '"onlyQuery":"$input.params(\'onlyq\')",'
    '"onlyHeader":"$input.params(\'x-onlyh\')",'
    '"absent":"$input.params(\'nosuch\')"}'
)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises on anything but the resource's not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _delete_rest_api(ag, api_id: str) -> None:
    """DeleteRestApi, backing off while the account's fixed delete rate is spent."""
    for attempt in range(10):
        try:
            ag.delete_rest_api(restApiId=api_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NotFoundException":
                return
            if code != "TooManyRequestsException" or attempt == 9:
                raise
            time.sleep(min(2 * 2 ** attempt, 30))


def _tls(ctx) -> ssl.SSLContext:
    """Verify the target's certificate, against ctx.http_verify's CA bundle when it names one."""
    verify = ctx.http_verify
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _call(ctx, url: str, headers: dict) -> tuple[int, str]:
    """GET ``url`` and return the status and body text, error statuses included."""
    req = urllib.request.Request(url, method="GET", headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=20, context=_tls(ctx)) as resp:
            return resp.status, resp.read().decode()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode()


def _first_served(ctx, url: str, headers: dict, budget_s: float = 120.0) -> tuple[int, str]:
    """The first answer the stage gives once it routes ``url`` to the deployed method."""
    deadline = time.monotonic() + budget_s
    while True:
        status, text = _call(ctx, url, headers)
        if status == 200:
            return status, text
        if time.monotonic() > deadline:
            raise AssertionError(f"stage never served {url!r}: last answer {status} {text!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A mock integration response template reads method request parameters with $input.params(x),
    taking a name from the path before the query string before a header, and rendering a missing
    one as empty.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/api-gateway-mapping-template-reference.html
    """
    ag = ctx.client("apigateway")
    # Its own backoff paces DeleteRestApi, so the SDK makes one attempt per call.
    deleter = ctx.client("apigateway", config=Config(retries={"max_attempts": 1}))
    api_id = ag.create_rest_api(
        name=ctx.unique_name("sim2real-params-order-"),
        description="sim2real params lookup order",
        endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": "params-lookup-order"},
    )["id"]
    ctx.on_cleanup(lambda: _delete_rest_api(deleter, api_id))

    root_id = next(r["id"] for r in ag.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    plain_id = ag.create_resource(restApiId=api_id, parentId=root_id, pathPart="plain")["id"]
    keyed_id = ag.create_resource(restApiId=api_id, parentId=root_id, pathPart="{k}")["id"]
    for resource_id in (plain_id, keyed_id):
        ag.put_method(restApiId=api_id, resourceId=resource_id, httpMethod="GET",
                      authorizationType="NONE")
        ag.put_integration(restApiId=api_id, resourceId=resource_id, httpMethod="GET",
                           type="MOCK", requestTemplates={"application/json": '{"statusCode": 200}'})
        ag.put_method_response(restApiId=api_id, resourceId=resource_id, httpMethod="GET",
                               statusCode="200")
        ag.put_integration_response(restApiId=api_id, resourceId=resource_id, httpMethod="GET",
                                    statusCode="200", selectionPattern="",
                                    responseTemplates={"application/json": _RESPONSE_TEMPLATE})

    deployment_id = ag.create_deployment(restApiId=api_id)["id"]
    ag.create_stage(restApiId=api_id, stageName="lookup", deploymentId=deployment_id,
                    tags={"sim2real": "params-lookup-order"})
    ctx.on_cleanup(_teardown(lambda: ag.delete_stage(restApiId=api_id, stageName="lookup"),
                             "NotFoundException"))
    base = ctx.api_url(api_id, "lookup")
    headers = {"k": "from-header", "x-onlyh": "header-only"}

    # The name "k" is the path segment, a query parameter and a header at once.
    status, text = _first_served(ctx, f"{base}/from-path?k=from-query&onlyq=query-only", headers)
    got = json.loads(text)
    assert got == {"k": "from-path", "onlyQuery": "query-only", "onlyHeader": "header-only",
                   "absent": ""}, f"path-keyed render was {got!r}"

    # Without a path parameter of that name the query string is consulted before the header.
    status, text = _call(ctx, f"{base}/plain?k=from-query&onlyq=query-only", headers)
    assert status == 200, f"plain resource answered {status} {text!r}"
    got = json.loads(text)
    assert got == {"k": "from-query", "onlyQuery": "query-only", "onlyHeader": "header-only",
                   "absent": ""}, f"query-over-header render was {got!r}"

    # With neither path nor query carrying it, the header value is the one rendered.
    status, text = _call(ctx, f"{base}/plain", headers)
    assert status == 200, f"header-only request answered {status} {text!r}"
    got = json.loads(text)
    assert got == {"k": "from-header", "onlyQuery": "", "onlyHeader": "header-only",
                   "absent": ""}, f"header fallback render was {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
