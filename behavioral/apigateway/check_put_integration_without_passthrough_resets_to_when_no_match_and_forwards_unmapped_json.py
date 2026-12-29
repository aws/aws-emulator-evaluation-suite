"""put-integration-without-passthrough-resets-to-when-no-match-and-forwards-unmapped-json."""
from __future__ import annotations

import re
import ssl
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-integration-without-passthrough-resets-to-when-no-match-and-forwards-unmapped-json"
GROUP = "integration"
SERVICES = ["apigateway"]

_XML_TEMPLATE = '{"statusCode": 200}'
# Read by the mock only when the body reaches it untransformed.
_JSON_BODY = b'{"statusCode": 202}'
_XML_BODY = b"<order><id>7</id></order>"


def _undo_or_gone(undo, *gone_codes: str):
    """A cleanup calling ``undo()`` that raises on every error but the given not-found codes."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return call


def _remove_api(ag, api_id: str) -> None:
    """DeleteRestApi under a bounded backoff while the account's delete rate is spent."""
    wait = 2.0
    for attempt in range(8):
        try:
            ag.delete_rest_api(restApiId=api_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NotFoundException":
                return
            if code != "TooManyRequestsException" or attempt == 7:
                raise
        time.sleep(wait)
        wait = min(wait * 2, 30.0)


def _ssl_context(verify):
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _send(url: str, verify, content_type: str, payload: bytes) -> tuple[int | None, str]:
    """(status, text) of one POST; no response at all gives (None, the error's repr)."""
    req = urllib.request.Request(url, data=payload, method="POST",
                                 headers={"Content-Type": content_type,
                                          "Accept": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=20, context=_ssl_context(verify)) as resp:
            return resp.status, resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", "replace")
    except OSError as exc:
        return None, repr(exc)


def _until(ctx, url: str, content_type: str, payload: bytes, want: int) -> tuple[int | None, str]:
    """POST until the stage answers ``want`` (a deployment taking effect); raises at the deadline."""
    left = ctx.time_left()
    cap = 120.0 if left is None else max(5.0, min(120.0, left - 90.0))
    deadline = time.monotonic() + cap
    while True:
        got = _send(url, ctx.http_verify, content_type, payload)
        if got[0] == want:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"POST {content_type} never answered {want}; last {got!r}")
        time.sleep(2.0)


def _integrate(ag, api_id: str, resource_id: str, **passthrough) -> dict:
    """A MOCK whose only request template is for application/xml, with its two responses.

    PutIntegration replaces the whole integration, so its responses are put again each time.
    """
    out = ag.put_integration(restApiId=api_id, resourceId=resource_id, httpMethod="POST",
                             type="MOCK", requestTemplates={"application/xml": _XML_TEMPLATE},
                             **passthrough)
    for status, marker in (("200", "mapped-by-xml-template"), ("202", "body-forwarded-as-is")):
        ag.put_integration_response(restApiId=api_id, resourceId=resource_id, httpMethod="POST",
                                    statusCode=status,
                                    selectionPattern="" if status == "200" else status,
                                    responseTemplates={"application/json": marker})
    return out


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation",
      "dp:endpoint", "plane:control", "plane:data")
def run(ctx) -> None:
    """A PutIntegration that omits passthroughBehavior stores WHEN_NO_MATCH, even over a NEVER one,
    so an application/json body no template maps reaches the mock untransformed instead of a 415.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/integration-passthrough-behaviors.html
    """
    ag = ctx.client("apigateway")
    api_id = ag.create_rest_api(
        name=ctx.unique_name("sim2real-ptdefault-"),
        description="sim2real default passthrough behavior",
        endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": "passthrough-default"},
    )["id"]
    ctx.on_cleanup(lambda a=api_id: _remove_api(ag, a))
    assert re.fullmatch(r"[a-z0-9]{10}", api_id), f"CreateRestApi id has {len(api_id)} chars"

    root_id = next(r["id"] for r in ag.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    orders_id = ag.create_resource(restApiId=api_id, parentId=root_id, pathPart="orders")["id"]
    assert re.fullmatch(r"[a-z0-9]{6}", orders_id), f"CreateResource id has {len(orders_id)} chars"
    ag.put_method(restApiId=api_id, resourceId=orders_id, httpMethod="POST",
                  authorizationType="NONE")
    for status in ("200", "202"):
        ag.put_method_response(restApiId=api_id, resourceId=orders_id, httpMethod="POST",
                               statusCode=status)
    strict = _integrate(ag, api_id, orders_id, passthroughBehavior="NEVER")
    assert strict["passthroughBehavior"] == "NEVER", f"PutIntegration stored {strict!r}"

    stage = "orders"
    ag.create_deployment(restApiId=api_id, stageName=stage)
    ctx.on_cleanup(_undo_or_gone(
        lambda a=api_id, s=stage: ag.delete_stage(restApiId=a, stageName=s), "NotFoundException"))
    url = f"{ctx.rest_api_url(api_id, stage)}/orders"

    mapped = _until(ctx, url, "application/xml", _XML_BODY, 200)
    assert mapped == (200, "mapped-by-xml-template"), f"the mapped type answered {mapped!r}"
    refused = _send(url, ctx.http_verify, "application/json", _JSON_BODY)
    assert refused == (415, '{"message": "Unsupported Media Type"}'), (
        f"under NEVER the unmapped application/json body answered {refused!r}")

    lax = _integrate(ag, api_id, orders_id)
    assert lax["passthroughBehavior"] == "WHEN_NO_MATCH", (
        f"PutIntegration without passthroughBehavior returned {lax.get('passthroughBehavior')!r}")
    stored = ag.get_integration(restApiId=api_id, resourceId=orders_id, httpMethod="POST")
    assert (stored["passthroughBehavior"], stored["requestTemplates"]) == (
        "WHEN_NO_MATCH", {"application/xml": _XML_TEMPLATE}), (
        f"GetIntegration read passthroughBehavior {stored.get('passthroughBehavior')!r}, "
        f"requestTemplates {stored.get('requestTemplates')!r}")

    ag.create_deployment(restApiId=api_id, stageName=stage)
    forwarded = _until(ctx, url, "application/json", _JSON_BODY, 202)
    assert forwarded == (202, "body-forwarded-as-is"), (
        f"the unmapped application/json body under the default answered {forwarded!r}")
    still_mapped = _send(url, ctx.http_verify, "application/xml", _XML_BODY)
    assert still_mapped == (200, "mapped-by-xml-template"), (
        f"the mapped type under the default answered {still_mapped!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
