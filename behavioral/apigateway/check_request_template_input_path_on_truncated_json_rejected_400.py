"""request-template-input-path-on-truncated-json-rejected-400."""
from __future__ import annotations

import json
import secrets
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "request-template-input-path-on-truncated-json-rejected-400"
GROUP = "mapping-templates"
SERVICES = ["apigateway"]

_BY_PATH = '{"statusCode": #if($input.path(\'$.kind\') == "parcel")201#{else}200#end}'
_BY_BODY = '{"statusCode": #if($input.body.length() > 0)201#{else}200#end}'
_TRUNCATED = b'{"kind": "parcel", "weight":'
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


def _mock(template: str) -> dict:
    return {"type": "MOCK", "passthroughBehavior": "NEVER",
            "requestTemplates": {"application/json": template}}


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:endpoint",
      "plane:data")
def run(ctx) -> None:
    """A request template that evaluates $input.path refuses a truncated JSON body with 400 'Could not
    process payload' before any integration runs; a template reading only $input.body accepts the
    same bytes, and well-formed JSON passes the $input.path template.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/api-gateway-mapping-template-reference.html
    """
    ag = ctx.client("apigateway")
    api_id, root_id = _rest_api(ctx, ag)
    answers = {"200": ("", '{"took": "default"}'), "201": ("201", '{"took": "matched"}')}
    _post_route(ctx, ag, api_id, root_id, "parsed", _mock(_BY_PATH), answers)
    _post_route(ctx, ag, api_id, root_id, "verbatim", _mock(_BY_BODY), answers)
    stage = "v" + secrets.token_hex(4)
    _deploy(ctx, ag, api_id, stage)
    base = ctx.rest_api_url(api_id, stage)

    status, _, text = _until_live(ctx, f"{base}/parsed", b'{"kind": "parcel", "weight": 3}', _JSON)
    assert (status, json.loads(text)) == (201, {"took": "matched"}), (
        f"control: well-formed JSON must reach $input.path and match; got {status!r} {text[:200]!r}")

    status, head, text = _post(ctx, f"{base}/parsed", _TRUNCATED, _JSON)
    assert (status, head.get("x-amzn-errortype"), text) == (
        400, "BadRequestException", '{"message": "Could not process payload"}'), (
        f"$input.path over a truncated JSON body must be refused with 400 BadRequestException "
        f"'Could not process payload'; got {status!r} {head.get('x-amzn-errortype')!r} {text[:200]!r}")

    status, _, text = _post(ctx, f"{base}/verbatim", _TRUNCATED, _JSON)
    assert (status, json.loads(text)) == (201, {"took": "matched"}), (
        f"a template reading only $input.body must accept the same truncated bytes and match; "
        f"got {status!r} {text[:200]!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
