"""request-template-if-branch-selects-the-mock-status."""
from __future__ import annotations

import json
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "request-template-if-branch-selects-the-mock-status"
GROUP = "mapping-templates"
SERVICES = ["apigateway"]

_BRANCHING = """#set($kind = $input.path('$.kind'))
#if($kind == "gone")
{"statusCode": 410}
#elseif($kind == "new")
{"statusCode": 201}
#else
{"statusCode": 200}
#end"""

_OUTCOMES = {"200": ("", "fallthrough"), "201": ("201", "created"), "410": ("410", "removed")}


def _teardown(undo, *gone_codes):
    """A cleanup that treats only ``gone_codes`` as already deleted and raises anything else."""

    def _run():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return _run


def _drop_api(apigw, api_id):
    """DeleteRestApi is rate limited per account, so a refusal for rate is retried with backoff."""
    pause = 2.0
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
        time.sleep(pause)
        pause = min(pause * 2, 30.0)
    raise AssertionError(f"rest api still present after 8 delete attempts (id length {len(api_id)})")


def _post(ctx, url, kind):
    reply = requests.post(url, data=json.dumps({"kind": kind}),
                          headers={"Content-Type": "application/json"}, timeout=20,
                          verify=ctx.http_verify)
    try:
        doc = json.loads(reply.text)
    except ValueError:
        doc = None
    return reply.status_code, doc, reply.text


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A MOCK request template's #if/#elseif/#else on the JSON body picks the statusCode the mock
    returns, and that code selects the matching integration response at the stage.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/how-to-mock-integration.html
    """
    apigw = ctx.client("apigateway")
    api_id = apigw.create_rest_api(
        name=ctx.unique_name("sim2real-ifbranch-"), description="sim2real if branch template",
        endpointConfiguration={"types": ["REGIONAL"]}, tags={"sim2real": CHECK},
    )["id"]
    ctx.on_cleanup(lambda: _drop_api(apigw, api_id))
    root = next(r["id"] for r in apigw.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    rid = apigw.create_resource(restApiId=api_id, parentId=root, pathPart="items")["id"]
    apigw.put_method(restApiId=api_id, resourceId=rid, httpMethod="POST", authorizationType="NONE")
    apigw.put_integration(
        restApiId=api_id, resourceId=rid, httpMethod="POST", type="MOCK",
        requestTemplates={"application/json": _BRANCHING}, passthroughBehavior="NEVER",
    )
    for status, (pattern, label) in _OUTCOMES.items():
        apigw.put_method_response(restApiId=api_id, resourceId=rid, httpMethod="POST",
                                  statusCode=status)
        apigw.put_integration_response(
            restApiId=api_id, resourceId=rid, httpMethod="POST", statusCode=status,
            selectionPattern=pattern, responseTemplates={"application/json": f'{{"branch":"{label}"}}'},
        )
    stage = "branches"
    apigw.create_deployment(restApiId=api_id, stageName=stage)
    ctx.on_cleanup(_teardown(
        lambda: apigw.delete_stage(restApiId=api_id, stageName=stage), "NotFoundException"))
    url = f"{ctx.api_url(api_id, stage)}/items"

    deadline = time.monotonic() + 180
    while True:
        got = _post(ctx, url, "new")
        if got[1] is not None and "branch" in got[1]:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"POST {url} never reached the mock; last {got[0]}: {got[2][:300]!r}")
        time.sleep(2)
    assert got[:2] == (201, {"branch": "created"}), (
        f"kind=new must take the #elseif branch (201, created); got {got[0]} {got[2]!r}"
    )
    gone = _post(ctx, url, "gone")
    assert gone[:2] == (410, {"branch": "removed"}), (
        f"kind=gone must take the #if branch (410, removed); got {gone[0]} {gone[2]!r}"
    )
    other = _post(ctx, url, "ordinary")
    assert other[:2] == (200, {"branch": "fallthrough"}), (
        f"an unmatched kind must take the #else branch (200, fallthrough); got {other[0]} {other[2]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
