"""apigw-mock-request-template-input-json-path-picks-the-status."""
from __future__ import annotations

import json
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "apigw-mock-request-template-input-json-path-picks-the-status"
GROUP = "mapping-templates"
SERVICES = ["apigateway"]

# The mock reads its status from the nested member only; the top-level "code" is a decoy.
_PICK_TEMPLATE = '{"statusCode": $input.json(\'$.order.code\')}'
_BRANCHES = {
    "200": (None, '{"branch": "fallback"}'),
    "201": ("201", '{"branch": "created"}'),
    "202": ("202", '{"branch": "accepted"}'),
}


def _drop(delete, *gone: str):
    """Cleanup that treats only the listed not-found codes as already deleted."""

    def run_delete() -> None:
        try:
            delete()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return run_delete


def _paced(call, *, attempts: int = 8):
    """call(), sent again with backoff only while the control plane answers TooManyRequests."""
    for n in range(attempts):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "TooManyRequestsException" or n == attempts - 1:
                raise
            time.sleep(min(8.0, 2.0**n))


def _post(ctx, url: str, body: dict):
    """(status, parsed JSON or raw text) of a JSON POST to the stage."""
    answer = requests.post(
        url, data=json.dumps(body), headers={"Content-Type": "application/json"},
        timeout=20, verify=ctx.http_verify,
    )
    try:
        return answer.status_code, answer.json()
    except ValueError:
        return answer.status_code, answer.text


def _first_served(ctx, url: str, body: dict, *, budget_s: float = 150.0):
    """POST until the new stage answers with something other than its not-yet-live 403/404."""
    left = ctx.time_left()
    budget = budget_s if left is None else min(budget_s, max(10.0, left - 60.0))
    deadline = time.monotonic() + budget
    while True:
        try:
            status, payload = _post(ctx, url, body)
        except requests.ConnectionError as exc:
            # A new API's host can take a while to resolve; the deadline below still bounds it.
            status, payload = None, repr(exc)
        if status not in (None, 403, 404):
            return status, payload
        if time.monotonic() >= deadline:
            raise AssertionError(
                f"the deployed stage never went live at {url}: last answer {status!r} {payload!r}"
            )
        time.sleep(2.0)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A mock request template's $input.json('$.order.code') renders the nested body member as JSON,
    so the value sent at that path, not a same-named top-level member, picks the integration response.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/api-gateway-mapping-template-reference.html
    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/how-to-mock-integration.html
    """
    ag = ctx.client("apigateway")

    api_id = _paced(lambda: ag.create_rest_api(
        name=ctx.unique_name("sim2real-behav-apigw-injson-"),
        description="sim2real input.json status pick",
        endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK},
    ))["id"]
    ctx.on_cleanup(_drop(lambda: _paced(lambda: ag.delete_rest_api(restApiId=api_id)),
                         "NotFoundException"))

    root = next(i["id"] for i in ag.get_resources(restApiId=api_id)["items"] if i["path"] == "/")
    res_id = _paced(lambda: ag.create_resource(
        restApiId=api_id, parentId=root, pathPart="pick"))["id"]
    ctx.on_cleanup(_drop(lambda: _paced(
        lambda: ag.delete_resource(restApiId=api_id, resourceId=res_id)), "NotFoundException"))

    _paced(lambda: ag.put_method(restApiId=api_id, resourceId=res_id, httpMethod="POST",
                                 authorizationType="NONE"))
    _paced(lambda: ag.put_integration(
        restApiId=api_id, resourceId=res_id, httpMethod="POST", type="MOCK",
        passthroughBehavior="NEVER", requestTemplates={"application/json": _PICK_TEMPLATE}))
    for status, (pattern, template) in _BRANCHES.items():
        _paced(lambda s=status: ag.put_method_response(
            restApiId=api_id, resourceId=res_id, httpMethod="POST", statusCode=s))
        extra = {} if pattern is None else {"selectionPattern": pattern}
        _paced(lambda s=status, t=template, e=extra: ag.put_integration_response(
            restApiId=api_id, resourceId=res_id, httpMethod="POST", statusCode=s,
            responseTemplates={"application/json": t}, **e))

    stage = "pick"
    _paced(lambda: ag.create_deployment(restApiId=api_id, stageName=stage))
    ctx.on_cleanup(_drop(lambda: _paced(
        lambda: ag.delete_stage(restApiId=api_id, stageName=stage)), "NotFoundException"))
    url = f"{ctx.api_url(api_id, stage)}/pick"

    got = _first_served(ctx, url, {"order": {"code": 201}, "code": 202})
    assert got == (201, {"branch": "created"}), (
        f"nested order.code 201 beside a top-level code 202 must select the 201 branch; "
        f"the stage answered {got!r}"
    )

    swapped = _post(ctx, url, {"order": {"code": 202}, "code": 201})
    assert swapped == (202, {"branch": "accepted"}), (
        f"swapping the values must follow the nested member to the 202 branch; "
        f"the stage answered {swapped!r}"
    )

    fallback = _post(ctx, url, {"order": {"code": 200, "note": "plain"}})
    assert fallback == (200, {"branch": "fallback"}), (
        f"order.code 200 matches no selection pattern and must take the default 200 branch; "
        f"the stage answered {fallback!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
