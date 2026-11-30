"""apigw-mock-request-template-urlencode-form-encodes-a-header."""
from __future__ import annotations

import json
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "apigw-mock-request-template-urlencode-form-encodes-a-header"
GROUP = "mapping-templates"
SERVICES = ["apigateway"]

# The template compares its own encoding of x-raw with the caller's x-expect and answers
# 200 on a match, 409 otherwise, so the encoded text is graded inside the request phase.
_COMPARE_TEMPLATE = (
    "#set($encoded = $util.urlEncode($input.params('x-raw')))\n"
    "#if($encoded == $input.params('x-expect'))\n"
    '{"statusCode": 200}\n'
    "#else\n"
    '{"statusCode": 409}\n'
    "#end"
)
# application/x-www-form-urlencoded: a space becomes '+', reserved characters are %XX in
# upper-case hex, and letters, digits and . - _ * pass through unchanged.
_RESERVED = ("two words/and=more&last", "two+words%2Fand%3Dmore%26last")
_UNRESERVED = ("Az09.-_*", "Az09.-_*")


def _undo_unless_gone(delete, *gone: str):
    """Teardown: returns quietly only when AWS says the resource is already gone."""

    def teardown() -> None:
        try:
            delete()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return teardown


def _with_backoff(call, *, attempts: int = 8):
    """Retries call() only on control-plane throttling, at most `attempts` times."""
    for n in range(attempts):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "TooManyRequestsException" or n == attempts - 1:
                raise
            time.sleep(min(8.0, 2.0**n))


def _send(ctx, url: str, raw: str, expect: str):
    """(status, body) of a POST carrying the raw value and the encoding the caller expects."""
    answer = requests.post(
        url, data=b"{}", timeout=20, verify=ctx.http_verify,
        headers={"Content-Type": "application/json", "x-raw": raw, "x-expect": expect},
    )
    try:
        return answer.status_code, answer.json()
    except ValueError:
        return answer.status_code, answer.text


def _once_live(ctx, url: str, raw: str, expect: str, *, budget_s: float = 150.0):
    """Sends until the fresh stage stops answering its not-yet-live 403/404."""
    left = ctx.time_left()
    budget = budget_s if left is None else min(budget_s, max(10.0, left - 60.0))
    deadline = time.monotonic() + budget
    while True:
        try:
            status, body = _send(ctx, url, raw, expect)
        except requests.ConnectionError as exc:
            # A new API's host can take a while to resolve; the deadline below still bounds it.
            status, body = None, repr(exc)
        if status not in (None, 403, 404):
            return status, body
        if time.monotonic() >= deadline:
            raise AssertionError(f"stage at {url} never went live; last answer {status!r} {body!r}")
        time.sleep(2.0)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """$util.urlEncode in a mock request template form-encodes a method request header: a space
    becomes '+', '/', '=' and '&' become upper-case %XX, and letters, digits and . - _ * stay as sent.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/api-gateway-mapping-template-reference.html
    """
    ag = ctx.client("apigateway")

    api_id = _with_backoff(lambda: ag.create_rest_api(
        name=ctx.unique_name("sim2real-behav-apigw-urlenc-"),
        description="sim2real urlEncode request template",
        endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK},
    ))["id"]
    ctx.on_cleanup(_undo_unless_gone(
        lambda: _with_backoff(lambda: ag.delete_rest_api(restApiId=api_id)), "NotFoundException"))

    items = ag.get_resources(restApiId=api_id)["items"]
    root = [i["id"] for i in items if i["path"] == "/"]
    assert len(root) == 1, f"a new REST API must expose exactly one '/' resource, saw {items!r}"
    res_id = _with_backoff(lambda: ag.create_resource(
        restApiId=api_id, parentId=root[0], pathPart="encode"))["id"]
    ctx.on_cleanup(_undo_unless_gone(lambda: _with_backoff(
        lambda: ag.delete_resource(restApiId=api_id, resourceId=res_id)), "NotFoundException"))

    _with_backoff(lambda: ag.put_method(
        restApiId=api_id, resourceId=res_id, httpMethod="POST", authorizationType="NONE",
        requestParameters={"method.request.header.x-raw": True,
                           "method.request.header.x-expect": True}))
    _with_backoff(lambda: ag.put_integration(
        restApiId=api_id, resourceId=res_id, httpMethod="POST", type="MOCK",
        passthroughBehavior="NEVER", requestTemplates={"application/json": _COMPARE_TEMPLATE}))
    for code, extra, verdict in (("200", {}, "same"), ("409", {"selectionPattern": "409"}, "differs")):
        _with_backoff(lambda c=code: ag.put_method_response(
            restApiId=api_id, resourceId=res_id, httpMethod="POST", statusCode=c))
        _with_backoff(lambda c=code, e=extra, v=verdict: ag.put_integration_response(
            restApiId=api_id, resourceId=res_id, httpMethod="POST", statusCode=c,
            responseTemplates={"application/json": json.dumps({"encoding": v})}, **e))

    stage = "enc"
    _with_backoff(lambda: ag.create_deployment(restApiId=api_id, stageName=stage))
    ctx.on_cleanup(_undo_unless_gone(lambda: _with_backoff(
        lambda: ag.delete_stage(restApiId=api_id, stageName=stage)), "NotFoundException"))
    url = f"{ctx.api_url(api_id, stage)}/encode"

    raw, encoded = _RESERVED
    got = _once_live(ctx, url, raw, encoded)
    assert got == (200, {"encoding": "same"}), (
        f"$util.urlEncode({raw!r}) must equal {encoded!r}; the stage answered {got!r}"
    )

    # The comparison is live: the same raw value against itself must take the other branch.
    unchanged = _send(ctx, url, raw, raw)
    assert unchanged == (409, {"encoding": "differs"}), (
        f"$util.urlEncode({raw!r}) must differ from the unencoded text; "
        f"the stage answered {unchanged!r}"
    )

    safe, safe_encoded = _UNRESERVED
    neighbour = _send(ctx, url, safe, safe_encoded)
    assert neighbour == (200, {"encoding": "same"}), (
        f"$util.urlEncode({safe!r}) must leave unreserved characters as sent; "
        f"the stage answered {neighbour!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
