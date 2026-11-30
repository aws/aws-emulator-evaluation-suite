"""mock-request-template-context-identity-user-agent-selects-status."""
from __future__ import annotations

import json
import secrets
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "mock-request-template-context-identity-user-agent-selects-status"
GROUP = "mapping-templates"
SERVICES = ["apigateway"]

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


def _selector(agent: str) -> str:
    """A request template whose statusCode follows $context.identity.userAgent and apiKey."""
    return (
        "#set($who = $context.identity.userAgent)\n"
        "#set($key = \"$!context.identity.apiKey\")\n"
        '{"statusCode": '
        f'#if($who == "{agent}" && $key == "")201'
        f'#elseif($who.toLowerCase() == "{agent}")202'
        "#{else}200#end}"
    )


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A MOCK request template sees the caller's User-Agent, case preserved, as
    $context.identity.userAgent and no API key on a keyless method, and routes the statusCode on them.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/api-gateway-mapping-template-reference.html
    """
    ag = ctx.client("apigateway")
    agent = f"sim2real-caller-{secrets.token_hex(4)}"
    api_id, root_id = _rest_api(ctx, ag)
    _post_route(ctx, ag, api_id, root_id, "whoami",
                {"type": "MOCK", "passthroughBehavior": "NEVER",
                 "requestTemplates": {"application/json": _selector(agent)}},
                {"200": ("", '{"seen": "other"}'),
                 "201": ("201", '{"seen": "exact"}'),
                 "202": ("202", '{"seen": "case-folded"}')})
    stage = "v" + secrets.token_hex(4)
    _deploy(ctx, ag, api_id, stage)
    url = f"{ctx.rest_api_url(api_id, stage)}/whoami"

    status, _, text = _until_live(ctx, url, b"{}", {**_JSON, "User-Agent": "sim2real-someone-else/1"})
    assert (status, json.loads(text)) == (200, {"seen": "other"}), (
        f"control: an unrelated User-Agent must take the default branch; got {status!r} {text[:200]!r}")

    status, _, text = _post(ctx, url, b"{}", {**_JSON, "User-Agent": agent})
    assert (status, json.loads(text)) == (201, {"seen": "exact"}), (
        f"the exact User-Agent must reach $context.identity.userAgent, with no apiKey on a keyless "
        f"method, and emit 201; got {status!r} {text[:200]!r}")

    status, _, text = _post(ctx, url, b"{}", {**_JSON, "User-Agent": agent.upper()})
    assert (status, json.loads(text)) == (202, {"seen": "case-folded"}), (
        f"an upper-cased User-Agent must arrive with its case kept, failing the exact compare and "
        f"matching only after toLowerCase(), so 202; got {status!r} {text[:200]!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
