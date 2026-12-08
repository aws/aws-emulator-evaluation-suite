"""put-method-default-api-key-required-off-serves-keyless-call."""
from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-method-default-api-key-required-off-serves-keyless-call"
GROUP = "api-keys"
SERVICES = ["apigateway"]

_FORBIDDEN = "Forbidden"


def _gone_ok(undo):
    """A teardown that treats NotFoundException as already deleted and backs off on throttling."""

    def run_undo() -> None:
        pause = 2.0
        for attempt in range(8):
            try:
                undo()
                return
            except ClientError as exc:
                code = exc.response["Error"]["Code"]
                if code == "NotFoundException":
                    return
                if code != "TooManyRequestsException" or attempt == 7:
                    raise
            time.sleep(pause)
            pause = min(pause * 2, 30.0)

    return run_undo


def _tls(verify):
    """An SSL context for ``ctx.http_verify`` (True, False or a CA bundle path)."""
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _get(url, verify, headers=None):
    """GET ``url``; returns (status, body text). A connection failure raises AssertionError."""
    req = urllib.request.Request(url, method="GET", headers=headers or {})
    try:
        with urllib.request.urlopen(req, context=_tls(verify), timeout=30) as resp:  # noqa: S310
            return resp.status, resp.read().decode()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode()
    except (urllib.error.URLError, OSError) as exc:
        raise AssertionError(f"stage URL {url} did not answer: {exc!r}") from exc


def _await(url, verify, want, *, headers=None, budget_s=150.0):
    """Poll ``url`` until its status is ``want``: a deployment reaches the stage asynchronously."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            status, body = _get(url, verify, headers)
        except AssertionError:
            if time.monotonic() > deadline:
                raise
            status, body = None, ""
        if status == want:
            return body
        if time.monotonic() > deadline:
            raise AssertionError(f"{url} never answered {want} in {budget_s}s; last {status!r} {body!r}")
        time.sleep(2)


def _message(body):
    """The ``message`` member of an execute-api JSON error body, or the raw text."""
    try:
        return json.loads(body).get("message")
    except ValueError:
        return body


def _wire_mock(ag, api_id, resource_id, marker, **method_args):
    """GET on ``resource_id`` answered by a MOCK integration whose 200 body names ``marker``."""
    put = ag.put_method(restApiId=api_id, resourceId=resource_id, httpMethod="GET",
                        authorizationType="NONE", **method_args)
    ag.put_integration(restApiId=api_id, resourceId=resource_id, httpMethod="GET", type="MOCK",
                       requestTemplates={"application/json": '{"statusCode": 200}'})
    ag.put_method_response(restApiId=api_id, resourceId=resource_id, httpMethod="GET",
                           statusCode="200")
    ag.put_integration_response(restApiId=api_id, resourceId=resource_id, httpMethod="GET",
                                statusCode="200",
                                responseTemplates={"application/json": json.dumps({"m": marker})})
    return put


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation",
      "dp:endpoint", "plane:control", "plane:data")
def run(ctx) -> None:
    """A method put without apiKeyRequired reads back false and its stage serves a call with no key,
    while a keyed sibling refuses it; turning the flag on and redeploying makes it refuse too.

    Reference: https://docs.aws.amazon.com/apigateway/latest/api/API_PutMethod.html
    """
    ag = ctx.client("apigateway")
    api_id = ag.create_rest_api(name=ctx.unique_name("sim2real-keydefault-"),
                                endpointConfiguration={"types": ["REGIONAL"]},
                                tags={"sim2real": CHECK})["id"]
    ctx.on_cleanup(_gone_ok(lambda: ag.delete_rest_api(restApiId=api_id)))
    root = next(r["id"] for r in ag.get_resources(restApiId=api_id)["items"] if r["path"] == "/")

    open_id = ag.create_resource(restApiId=api_id, parentId=root, pathPart="open")["id"]
    keyed_id = ag.create_resource(restApiId=api_id, parentId=root, pathPart="keyed")["id"]
    put = _wire_mock(ag, api_id, open_id, "open-path")
    _wire_mock(ag, api_id, keyed_id, "keyed-path", apiKeyRequired=True)

    assert put.get("apiKeyRequired") is False, (
        f"PutMethod without apiKeyRequired answered apiKeyRequired={put.get('apiKeyRequired')!r}"
    )
    read = ag.get_method(restApiId=api_id, resourceId=open_id, httpMethod="GET")
    assert read.get("apiKeyRequired") is False, (
        f"GetMethod read apiKeyRequired={read.get('apiKeyRequired')!r} for a method put without it"
    )

    stage = "live"
    ag.create_deployment(restApiId=api_id, stageName=stage)
    ctx.on_cleanup(_gone_ok(lambda: ag.delete_stage(restApiId=api_id, stageName=stage)))
    base = ctx.api_url(api_id, stage).rstrip("/")

    body = _await(f"{base}/open", ctx.http_verify, 200)
    assert json.loads(body) == {"m": "open-path"}, f"keyless call to /open returned body {body!r}"

    status, keyed_body = _get(f"{base}/keyed", ctx.http_verify)
    assert (status, _message(keyed_body)) == (403, _FORBIDDEN), (
        f"keyless call to the keyed sibling returned {status!r} {keyed_body!r}, expected 403 Forbidden"
    )

    ag.update_method(restApiId=api_id, resourceId=open_id, httpMethod="GET",
                     patchOperations=[{"op": "replace", "path": "/apiKeyRequired", "value": "true"}])
    ag.create_deployment(restApiId=api_id, stageName=stage)
    refused = _await(f"{base}/open", ctx.http_verify, 403)
    assert _message(refused) == _FORBIDDEN, (
        f"/open with apiKeyRequired turned on refused a keyless call with body {refused!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
