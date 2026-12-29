"""deleted-and-added-methods-change-the-stage-only-after-redeploy."""
from __future__ import annotations

import re
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deleted-and-added-methods-change-the-stage-only-after-redeploy"
GROUP = "deployment"
SERVICES = ["apigateway"]

_UNROUTED = (403, "MissingAuthenticationTokenException", {"message": "Missing Authentication Token"})


def _purge_api(apigw, api_id: str) -> None:
    """DeleteRestApi has a per-account rate; its TooManyRequests refusal is retried after a pause."""
    gap = 2.0
    for attempt in range(9):
        try:
            apigw.delete_rest_api(restApiId=api_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NotFoundException":
                return
            if code != "TooManyRequestsException" or attempt == 8:
                raise
        time.sleep(gap)
        gap = min(gap * 2, 32.0)


def _refused(fn):
    """(code, message) of the refusal ``fn`` raises; an accepted call fails the check."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {out!r}")


def _route(apigw, api_id: str, parent: str, part: str) -> str:
    rid = apigw.create_resource(restApiId=api_id, parentId=parent, pathPart=part)["id"]
    assert re.fullmatch(r"[a-z0-9]{6}", rid), f"CreateResource /{part} returned id {rid!r}"
    apigw.put_method(restApiId=api_id, resourceId=rid, httpMethod="GET", authorizationType="NONE")
    apigw.put_integration(restApiId=api_id, resourceId=rid, httpMethod="GET", type="MOCK",
                          requestTemplates={"application/json": '{"statusCode": 200}'})
    apigw.put_method_response(restApiId=api_id, resourceId=rid, httpMethod="GET", statusCode="200")
    apigw.put_integration_response(restApiId=api_id, resourceId=rid, httpMethod="GET",
                                   statusCode="200",
                                   responseTemplates={"application/json": '{"route": "%s"}' % part})
    return rid


def _hit(ctx, url: str):
    """(status, x-amzn-ErrorType, body) of one unsigned GET; status None without an answer."""
    try:
        resp = requests.get(url, timeout=15, verify=ctx.http_verify)
    except requests.RequestException:
        return None, None, None
    try:
        return resp.status_code, resp.headers.get("x-amzn-ErrorType"), resp.json()
    except ValueError:
        return resp.status_code, resp.headers.get("x-amzn-ErrorType"), resp.text


def _settle(ctx, url: str, status: int, what: str):
    left = ctx.time_left()
    left = 600.0 if left is None else left
    deadline = time.monotonic() + max(10.0, min(240.0, (left - 120.0) / 3))
    while True:
        got = _hit(ctx, url)
        if got[0] == status:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: {status} never came back; last {got!r}")
        time.sleep(2)


def _served(part: str):
    return 200, None, {"route": part}


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """Methods deleted or added after a deployment change the stage only on a redeploy: until then
    the deleted GET keeps serving and the added one answers 403 MissingAuthenticationTokenException;
    after it they swap, and an untouched method serves throughout.
    """
    apigw = ctx.client("apigateway")
    api_id = apigw.create_rest_api(
        name=ctx.unique_name(),
        description="methods deleted and added between deployments",
        endpointConfiguration={"types": ["REGIONAL"]},
    )["id"]
    ctx.on_cleanup(lambda a=api_id: _purge_api(apigw, a))
    assert re.fullmatch(r"[a-z0-9]{10}", api_id), f"CreateRestApi returned id {api_id!r}"

    root = next(r["id"] for r in apigw.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    assert re.fullmatch(r"[a-z0-9]{10}", root), f"GetResources lists root id {root!r}"
    _route(apigw, api_id, root, "stay")
    retired = _route(apigw, api_id, root, "retired")
    stage = "edge"
    apigw.create_deployment(restApiId=api_id, stageName=stage)
    base = ctx.api_url(api_id, stage)
    stay, old, new = f"{base}/stay", f"{base}/retired", f"{base}/fresh"
    first = _settle(ctx, stay, 200, "GET /stay after the first deployment")
    assert first == _served("stay"), f"GET /stay served {first!r}"
    serving = _settle(ctx, old, 200, "GET /retired after the first deployment")
    assert serving == _served("retired"), f"GET /retired served {serving!r}"
    unknown = _hit(ctx, new)
    assert unknown == _UNROUTED, f"GET /fresh, never defined, answered {unknown!r}"

    apigw.delete_method(restApiId=api_id, resourceId=retired, httpMethod="GET")
    _route(apigw, api_id, root, "fresh")
    gone = _refused(lambda: apigw.get_method(restApiId=api_id, resourceId=retired,
                                             httpMethod="GET"))
    assert gone == ("NotFoundException", "Invalid Method identifier specified"), (
        f"GetMethod on the deleted GET /retired answered {gone!r}"
    )

    held = [(_hit(ctx, old), _hit(ctx, new)) for _ in range(3)]
    assert held == [(_served("retired"), _UNROUTED)] * 3, (
        f"before the redeploy GET /retired and GET /fresh answered {held!r}; the stage should "
        f"still serve the first deployment's methods"
    )

    apigw.create_deployment(restApiId=api_id, stageName=stage)
    dropped = _settle(ctx, old, 403, "GET /retired after the redeploy")
    assert dropped == _UNROUTED, f"the deleted method answered {dropped!r} after the redeploy"
    added = _settle(ctx, new, 200, "GET /fresh after the redeploy")
    assert added == _served("fresh"), f"the added method served {added!r} after the redeploy"
    kept = _hit(ctx, stay)
    assert kept == _served("stay"), f"the untouched GET /stay answered {kept!r} after the redeploy"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
