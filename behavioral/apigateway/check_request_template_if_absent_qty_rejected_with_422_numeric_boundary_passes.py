"""request-template-if-absent-qty-rejected-with-422-numeric-boundary-passes."""
from __future__ import annotations

import json
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "request-template-if-absent-qty-rejected-with-422-numeric-boundary-passes"
GROUP = "mapping-templates"
SERVICES = ["apigateway"]

# "$!qty" renders an absent or null member as the empty string, so the first branch catches both.
_GUARD = (
    "#set($qty = $input.path('$.qty'))\n"
    "#if(\"$!qty\" == \"\")\n"
    '{"statusCode": 422}\n'
    "#elseif($qty > 5)\n"
    '{"statusCode": 202}\n'
    "#else\n"
    '{"statusCode": 200}\n'
    "#end\n"
)

# status -> (selection pattern, verdict the integration response writes)
_ROUTES = {"200": ("", "small"), "202": ("202", "large"), "422": ("422", "missing")}


def _gone_ok(undo, *absent_codes):
    """Run ``undo``; only the named not-found codes count as already deleted."""

    def _do():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in absent_codes:
                raise

    return _do


def _remove_api(apigw, api_id):
    """DeleteRestApi has a low per-account rate, so a rate refusal backs off and tries again."""
    wait = 2.0
    for _ in range(8):
        try:
            apigw.delete_rest_api(restApiId=api_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NotFoundException":
                return
            if code != "TooManyRequestsException":
                raise
        time.sleep(wait)
        wait = min(wait * 2, 30.0)
    raise AssertionError("DeleteRestApi still rate limited after 8 attempts")


def _send(ctx, url, payload):
    resp = requests.post(url, data=json.dumps(payload), timeout=20, verify=ctx.http_verify,
                         headers={"Content-Type": "application/json"})
    try:
        verdict = resp.json().get("verdict")
    except (ValueError, AttributeError):
        verdict = None
    return resp.status_code, verdict, resp.text[:300]


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """An #if on an absent or null body member refuses the request with the 422 it maps, while
    #elseif compares the number: qty 5 is not above the bound (200) and qty 6 is (202).

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/how-to-mock-integration.html
    """
    apigw = ctx.client("apigateway")
    api_id = apigw.create_rest_api(
        name=ctx.unique_name("sim2real-ifqty-"), description="sim2real if on absent member",
        endpointConfiguration={"types": ["REGIONAL"]}, tags={"sim2real": CHECK},
    )["id"]
    ctx.on_cleanup(lambda: _remove_api(apigw, api_id))
    root_id = next(r["id"] for r in apigw.get_resources(restApiId=api_id)["items"]
                   if r["path"] == "/")
    leaf = apigw.create_resource(restApiId=api_id, parentId=root_id, pathPart="orders")["id"]
    apigw.put_method(restApiId=api_id, resourceId=leaf, httpMethod="POST",
                     authorizationType="NONE")
    apigw.put_integration(restApiId=api_id, resourceId=leaf, httpMethod="POST", type="MOCK",
                          passthroughBehavior="NEVER",
                          requestTemplates={"application/json": _GUARD})
    for status, (pattern, verdict) in _ROUTES.items():
        apigw.put_method_response(restApiId=api_id, resourceId=leaf, httpMethod="POST",
                                  statusCode=status)
        apigw.put_integration_response(
            restApiId=api_id, resourceId=leaf, httpMethod="POST", statusCode=status,
            selectionPattern=pattern,
            responseTemplates={"application/json": json.dumps({"verdict": verdict})},
        )
    stage = "live"
    apigw.create_deployment(restApiId=api_id, stageName=stage)
    ctx.on_cleanup(_gone_ok(lambda: apigw.delete_stage(restApiId=api_id, stageName=stage),
                            "NotFoundException"))
    url = f"{ctx.api_url(api_id, stage)}/orders"

    # A new stage can answer 403 or 404 until its deployment is served.
    deadline = time.monotonic() + 150
    while True:
        upper = _send(ctx, url, {"qty": 6})
        if upper[1] is not None:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"stage never served the mock; last {upper[0]}: {upper[2]!r}")
        time.sleep(2)
    assert upper[:2] == (202, "large"), f"qty 6 must take the #elseif branch (202); got {upper!r}"

    at_bound = _send(ctx, url, {"qty": 5})
    assert at_bound[:2] == (200, "small"), (
        f"qty 5 is not greater than 5 and must fall to #else (200); got {at_bound!r}"
    )
    zero = _send(ctx, url, {"qty": 0})
    assert zero[:2] == (200, "small"), (
        f"qty 0 renders as '0', not empty, so it must fall to #else (200); got {zero!r}"
    )

    absent = _send(ctx, url, {"item": "widget"})
    assert absent[:2] == (422, "missing"), (
        f"a body without qty must be refused by the #if branch (422); got {absent!r}"
    )
    null_qty = _send(ctx, url, {"qty": None})
    assert null_qty[:2] == (422, "missing"), (
        f"a null qty must be refused by the #if branch (422); got {null_qty!r}"
    )

    again = _send(ctx, url, {"qty": 6})
    assert again[:2] == (202, "large"), (
        f"after the refusals the same stage must still accept qty 6 (202); got {again!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
