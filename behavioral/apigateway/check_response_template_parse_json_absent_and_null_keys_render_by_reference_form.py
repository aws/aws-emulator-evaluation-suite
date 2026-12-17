"""response-template-parse-json-absent-and-null-keys-render-by-reference-form."""
from __future__ import annotations

import json
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "response-template-parse-json-absent-and-null-keys-render-by-reference-form"
GROUP = "mapping-templates"
SERVICES = ["apigateway"]

# Unlike stock Velocity, a normal reference to a null renders empty here, the same as $!.
_RENDER = (
    "#set($doc = $util.parseJson($input.params('doc')))\n"
    '{"label": "$doc.label", "count": $doc.items.size(), "quietNull": "$!doc.blank", '
    '"quietAbsent": "$!doc.nothere", "loudNull": "$doc.blank", "loudAbsent": "$doc.nothere"}'
)


def _tolerate_absent(undo, *absent_codes):
    """Wrap ``undo`` so that only ``absent_codes`` pass silently; any other error raises."""

    def _invoke():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in absent_codes:
                raise

    return _invoke


def _retire_api(apigw, api_id):
    """Delete the REST API, backing off while the account-level delete rate refuses it."""
    sleep_s = 2.0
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
        time.sleep(sleep_s)
        sleep_s = min(sleep_s * 2, 30.0)
    raise AssertionError("DeleteRestApi was refused for rate on all 8 attempts")


def _fetch(ctx, url, doc):
    resp = requests.get(url, params={"doc": json.dumps(doc)}, timeout=20,
                        verify=ctx.http_verify, headers={"Content-Type": "application/json"})
    try:
        parsed = resp.json()
    except ValueError:
        parsed = None
    return resp.status_code, parsed, resp.text[:300]


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """$util.parseJson in an integration response template yields an object whose null and absent
    keys render empty through both $! and a normal reference, while set keys render their value.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/api-gateway-mapping-template-reference.html
    """
    apigw = ctx.client("apigateway")
    api_id = apigw.create_rest_api(
        name=ctx.unique_name("sim2real-pjnull-"), description="sim2real parseJson null keys",
        endpointConfiguration={"types": ["REGIONAL"]}, tags={"sim2real": CHECK},
    )["id"]
    ctx.on_cleanup(lambda: _retire_api(apigw, api_id))
    slash = next(r["id"] for r in apigw.get_resources(restApiId=api_id)["items"]
                 if r["path"] == "/")
    path_id = apigw.create_resource(restApiId=api_id, parentId=slash, pathPart="render")["id"]
    apigw.put_method(restApiId=api_id, resourceId=path_id, httpMethod="GET",
                     authorizationType="NONE")
    apigw.put_integration(restApiId=api_id, resourceId=path_id, httpMethod="GET", type="MOCK",
                          requestTemplates={"application/json": '{"statusCode": 200}'})
    apigw.put_method_response(restApiId=api_id, resourceId=path_id, httpMethod="GET",
                              statusCode="200")
    apigw.put_integration_response(restApiId=api_id, resourceId=path_id, httpMethod="GET",
                                   statusCode="200", selectionPattern="",
                                   responseTemplates={"application/json": _RENDER})
    stage = "render"
    apigw.create_deployment(restApiId=api_id, stageName=stage)
    ctx.on_cleanup(_tolerate_absent(
        lambda: apigw.delete_stage(restApiId=api_id, stageName=stage), "NotFoundException"))
    url = f"{ctx.api_url(api_id, stage)}/render"

    with_null = {"label": "north", "items": ["a", "b", "c"], "blank": None}
    # Until the deployment is live the stage answers 403 or 404 without the rendered body.
    until = time.monotonic() + 150
    while True:
        got = _fetch(ctx, url, with_null)
        if isinstance(got[1], dict) and "label" in got[1]:
            break
        if time.monotonic() > until:
            raise AssertionError(f"stage never rendered the template; last {got[0]}: {got[2]!r}")
        time.sleep(2)
    assert got[0] == 200, f"the mock must answer 200; got {got!r}"
    assert (got[1]["label"], got[1]["count"]) == ("north", 3), (
        f"label and items.size() must render from the parsed document; got {got[1]!r}"
    )
    assert (got[1]["quietNull"], got[1]["quietAbsent"]) == ("", ""), (
        f"$! must render a JSON null and an absent key as empty; got {got[1]!r}"
    )
    assert (got[1]["loudNull"], got[1]["loudAbsent"]) == ("", ""), (
        f"a normal reference to a null or absent key must render empty, not its text; got {got[1]!r}"
    )

    filled = _fetch(ctx, url, {"label": "south", "items": [], "blank": "set"})
    assert filled[0] == 200 and isinstance(filled[1], dict), f"the mock must answer 200; {filled!r}"
    expected = {"label": "south", "count": 0, "quietNull": "set", "quietAbsent": "",
                "loudNull": "set", "loudAbsent": ""}
    assert filled[1] == expected, (
        f"a set key must render its value under both reference forms; got {filled[1]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
