"""mock-request-template-input-path-reads-nested-members-into-status."""
from __future__ import annotations

import json
import secrets
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "mock-request-template-input-path-reads-nested-members-into-status"
GROUP = "mapping-templates"
SERVICES = ["apigateway"]

_SELECTOR = (
    "#set($state = $input.path('$.order.state'))\n"
    "#set($lines = $input.path('$.order.lines'))\n"
    '{"statusCode": #if($state == "held")409#elseif($lines.size() == 3)203#{else}200#end}'
)
_JSON = {"Content-Type": "application/json"}


def _tolerate(undo, *gone: str):
    """A cleanup that treats only the resource's own not-found codes as already deleted."""

    def cleanup() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return cleanup


def _paced(call, *, attempts: int = 8):
    """call(), sent again with backoff only while the control plane answers TooManyRequestsException."""
    for attempt in range(attempts):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "TooManyRequestsException" or attempt == attempts - 1:
                raise
            time.sleep(min(30.0, 2.0 * 2**attempt))


def _rest_api(ctx, ag) -> tuple[str, str]:
    """A tagged regional REST API whose deletion is registered at once; returns (api id, root id)."""
    api_id = _paced(lambda: ag.create_rest_api(
        name=ctx.unique_name("sim2real-vtl-"),
        description="sim2real mapping template behaviour",
        endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK},
    ))["id"]
    ctx.on_cleanup(_tolerate(lambda: _paced(lambda: ag.delete_rest_api(restApiId=api_id), attempts=9),
                             "NotFoundException"))
    items = _paced(lambda: ag.get_resources(restApiId=api_id, limit=50))["items"]
    roots = [item["id"] for item in items if item["path"] == "/"]
    assert len(roots) == 1, f"a new REST API must hold exactly one '/' resource, found {len(roots)}"
    return api_id, roots[0]


def _post_route(ctx, ag, api_id: str, root_id: str, part: str, integration: dict,
                responses: dict, *, method_params: dict | None = None) -> str:
    """POST /part with the given integration; responses maps a status to (selection pattern, template)."""
    resource_id = _paced(lambda: ag.create_resource(
        restApiId=api_id, parentId=root_id, pathPart=part))["id"]
    ctx.on_cleanup(_tolerate(
        lambda: _paced(lambda: ag.delete_resource(restApiId=api_id, resourceId=resource_id)),
        "NotFoundException"))
    _paced(lambda: ag.put_method(
        restApiId=api_id, resourceId=resource_id, httpMethod="POST", authorizationType="NONE",
        requestParameters=method_params or {}))
    _paced(lambda: ag.put_integration(
        restApiId=api_id, resourceId=resource_id, httpMethod="POST", **integration))
    for status, (pattern, template) in responses.items():
        _paced(lambda s=status: ag.put_method_response(
            restApiId=api_id, resourceId=resource_id, httpMethod="POST", statusCode=s))
        extra = {"responseTemplates": {"application/json": template}} if template is not None else {}
        _paced(lambda s=status, p=pattern, e=extra: ag.put_integration_response(
            restApiId=api_id, resourceId=resource_id, httpMethod="POST", statusCode=s,
            selectionPattern=p, **e))
    return resource_id


def _deploy(ctx, ag, api_id: str, stage: str) -> None:
    """Deploy the API to the named stage, its deletion registered at once."""
    _paced(lambda: ag.create_deployment(restApiId=api_id, stageName=stage))
    ctx.on_cleanup(_tolerate(
        lambda: _paced(lambda: ag.delete_stage(restApiId=api_id, stageName=stage)),
        "NotFoundException"))


def _post(ctx, url: str, body: bytes, headers: dict) -> tuple[int | None, dict, str]:
    """(status, lower-cased headers, body text) of one POST; a transport failure gives (None, {}, repr)."""
    try:
        answer = requests.post(url, data=body, headers=headers, timeout=20, verify=ctx.http_verify)
    except requests.RequestException as exc:
        return None, {}, repr(exc)
    return answer.status_code, {k.lower(): v for k, v in answer.headers.items()}, answer.text


def _until_live(ctx, url: str, body: bytes, headers: dict, *, budget_s: float = 180.0):
    """POST until a fresh stage stops answering 403 or a transport error; raises at the deadline."""
    deadline = time.monotonic() + budget_s
    while True:
        status, head, text = _post(ctx, url, body, headers)
        if status is not None and status != 403:
            return status, head, text
        if time.monotonic() >= deadline:
            raise AssertionError(
                f"POST {url} never reached the deployed method within {budget_s}s; "
                f"last answer {status!r} {text[:200]!r}")
        time.sleep(2.0)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A MOCK request template reads the stage request body through $input.path: a nested string
    member and the size() of a nested list decide the statusCode, while the same member at the top
    level or an absent member falls through to the default.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/api-gateway-mapping-template-reference.html
    """
    ag = ctx.client("apigateway")
    api_id, root_id = _rest_api(ctx, ag)
    _post_route(ctx, ag, api_id, root_id, "orders",
                {"type": "MOCK", "passthroughBehavior": "NEVER",
                 "requestTemplates": {"application/json": _SELECTOR}},
                {"200": ("", '{"branch": "default"}'),
                 "203": ("203", '{"branch": "three-lines"}'),
                 "409": ("409", '{"branch": "held"}')})
    stage = "v" + secrets.token_hex(4)
    _deploy(ctx, ag, api_id, stage)
    url = f"{ctx.rest_api_url(api_id, stage)}/orders"

    def send(doc: dict) -> tuple:
        status, _, text = _post(ctx, url, json.dumps(doc).encode(), _JSON)
        return status, text

    status, _, text = _until_live(ctx, url, b'{"order": {"lines": []}}', _JSON)
    assert (status, json.loads(text)) == (200, {"branch": "default"}), (
        f"control: an order with no state and an empty list must take the default branch; "
        f"got {status!r} {text[:200]!r}")

    held = send({"order": {"state": "held", "lines": ["a"]}})
    assert held[0] == 409 and json.loads(held[1]) == {"branch": "held"}, (
        f"$input.path('$.order.state') must read the nested 'held' and emit statusCode 409; "
        f"got {held!r}")

    three = send({"order": {"state": "open", "lines": ["a", "b", "c"]}})
    assert three[0] == 203 and json.loads(three[1]) == {"branch": "three-lines"}, (
        f"$input.path('$.order.lines').size() must count the 3 nested list elements and emit 203; "
        f"got {three!r}")

    shallow = send({"state": "held", "order": {"lines": ["a", "b"]}})
    assert shallow[0] == 200 and json.loads(shallow[1]) == {"branch": "default"}, (
        f"a top-level 'state' is not $.order.state and two lines are not three, so the default "
        f"branch must answer; got {shallow!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
