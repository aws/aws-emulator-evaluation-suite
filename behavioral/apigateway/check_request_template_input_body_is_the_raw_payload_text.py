"""request-template-input-body-is-the-raw-payload-text."""
from __future__ import annotations

import ssl
import time
import urllib.error
import urllib.request

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "request-template-input-body-is-the-raw-payload-text"
GROUP = "mapping-templates"
SERVICES = ["apigateway"]

# Spaces and a trailing zero a JSON re-serialisation would not keep.
_SPACED = '{ "price" :  10.00 }'
_COMPACT = '{"price":10.00}'

_RAW_TEMPLATE = (
    f"#if($input.body == '{_SPACED}')\n"
    '{"statusCode": 201}\n'
    "#else\n"
    '{"statusCode": 200}\n'
    "#end"
)
_JSON_TEMPLATE = (
    "#if($input.json('$') == '{\"price\":10.0}')\n"
    '{"statusCode": 202}\n'
    "#else\n"
    '{"statusCode": 200}\n'
    "#end"
)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises on anything but the resource's not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _delete_rest_api(ag, api_id: str) -> None:
    """DeleteRestApi, backing off while the account's fixed delete rate is spent."""
    for attempt in range(10):
        try:
            ag.delete_rest_api(restApiId=api_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NotFoundException":
                return
            if code != "TooManyRequestsException" or attempt == 9:
                raise
            time.sleep(min(2 * 2 ** attempt, 30))


def _tls(ctx) -> ssl.SSLContext:
    """Verify the target's certificate, against ctx.http_verify's CA bundle when it names one."""
    verify = ctx.http_verify
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _post(ctx, url: str, body: str) -> tuple[int, str]:
    """POST ``body`` as application/json; the status and body text, error statuses included."""
    req = urllib.request.Request(url, data=body.encode(), method="POST",
                                 headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=20, context=_tls(ctx)) as resp:
            return resp.status, resp.read().decode()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode()


def _mock_post(ag, api_id: str, resource_id: str, request_template: str, codes: dict) -> None:
    """A POST mock whose request template picks the status; each status answers its own label."""
    ag.put_method(restApiId=api_id, resourceId=resource_id, httpMethod="POST",
                  authorizationType="NONE")
    ag.put_integration(restApiId=api_id, resourceId=resource_id, httpMethod="POST", type="MOCK",
                       requestTemplates={"application/json": request_template})
    for code, label in codes.items():
        ag.put_method_response(restApiId=api_id, resourceId=resource_id, httpMethod="POST",
                               statusCode=code)
        ag.put_integration_response(restApiId=api_id, resourceId=resource_id, httpMethod="POST",
                                    statusCode=code, selectionPattern="" if code == "200" else code,
                                    responseTemplates={"application/json": label})


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """$input.body in a request template is the client's payload text byte for byte, whitespace and
    number spelling included, while $input.json('$') of the same payload is a re-serialised form.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/api-gateway-mapping-template-reference.html
    """
    ag = ctx.client("apigateway")
    # Its own backoff paces DeleteRestApi, so the SDK makes one attempt per call.
    deleter = ctx.client("apigateway", config=Config(retries={"max_attempts": 1}))
    api_id = ag.create_rest_api(
        name=ctx.unique_name("sim2real-rawbody-"),
        description="sim2real raw body in request template",
        endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": "raw-body-template"},
    )["id"]
    ctx.on_cleanup(lambda: _delete_rest_api(deleter, api_id))

    root_id = next(r["id"] for r in ag.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    raw_id = ag.create_resource(restApiId=api_id, parentId=root_id, pathPart="raw")["id"]
    json_id = ag.create_resource(restApiId=api_id, parentId=root_id, pathPart="json")["id"]
    _mock_post(ag, api_id, raw_id, _RAW_TEMPLATE, {"200": "raw-differs", "201": "raw-equal"})
    _mock_post(ag, api_id, json_id, _JSON_TEMPLATE, {"200": "json-differs", "202": "json-equal"})

    deployment_id = ag.create_deployment(restApiId=api_id)["id"]
    ag.create_stage(restApiId=api_id, stageName="body", deploymentId=deployment_id,
                    tags={"sim2real": "raw-body-template"})
    ctx.on_cleanup(_teardown(lambda: ag.delete_stage(restApiId=api_id, stageName="body"),
                             "NotFoundException"))
    base = ctx.api_url(api_id, "body")

    deadline = time.monotonic() + 120
    while True:
        got = _post(ctx, f"{base}/raw", _SPACED)
        if got[0] in (200, 201) or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert got == (201, "raw-equal"), f"the spaced payload as $input.body: {got!r}"

    # The same JSON value spelled without the spaces is different text, so it does not match.
    got = _post(ctx, f"{base}/raw", _COMPACT)
    assert got == (200, "raw-differs"), f"the compact payload as $input.body: {got!r}"

    got = _post(ctx, f"{base}/json", _SPACED)
    assert got == (202, "json-equal"), f"the spaced payload as $input.json('$'): {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
