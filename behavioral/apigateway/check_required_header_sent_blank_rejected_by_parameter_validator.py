"""required-header-sent-blank-rejected-by-parameter-validator."""
from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "required-header-sent-blank-rejected-by-parameter-validator"
GROUP = "request-validation"
SERVICES = ["apigateway"]

_STAGE = "gate"
_HEADER = "x-tenant"
_PARAM = f"method.request.header.{_HEADER}"


def _teardown(undo, *not_found: str):
    """Cleanup that runs ``undo()``; it returns quietly only on the given not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _ssl_context(verify):
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _send(ctx, url: str, headers: dict):
    """(status, parsed JSON body or raw text) of a GET with ``headers``; None status on no answer."""
    req = urllib.request.Request(url, headers=headers, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=20, context=_ssl_context(ctx.http_verify)) as resp:
            status, text = resp.status, resp.read().decode()
    except urllib.error.HTTPError as exc:
        status, text = exc.code, exc.read().decode()
    except OSError:
        return None, ""
    try:
        return status, json.loads(text)
    except ValueError:
        return status, text


def _await(ctx, url: str, headers: dict, want, budget_s: float = 150.0):
    """Re-send until the answer equals ``want``; raise quoting the last answer."""
    left = ctx.time_left()
    deadline = time.monotonic() + (budget_s if left is None else max(10.0, min(budget_s, left - 60.0)))
    while True:
        got = _send(ctx, url, headers)
        if got == want:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"GET {url} with {headers!r} never answered {want!r}; last {got!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:endpoint",
      "plane:data")
def run(ctx) -> None:
    """A parameter validator refuses a required header sent with an empty value as missing,
    serves a one-character value, and lets the empty header through once it is optional.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/api-gateway-method-request-validation.html
    """
    ag = ctx.client("apigateway")
    api_id = ag.create_rest_api(
        name=ctx.unique_name("sim2real-blank-hdr-"),
        endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK},
    )["id"]
    ctx.on_cleanup(_teardown(lambda a=api_id: ag.delete_rest_api(restApiId=a), "NotFoundException"))

    roots = [r["id"] for r in ag.get_resources(restApiId=api_id)["items"] if r["path"] == "/"]
    assert len(roots) == 1, f"a new REST API listed {len(roots)} root resources"
    whoami = ag.create_resource(restApiId=api_id, parentId=roots[0], pathPart="whoami")["id"]
    checker = ag.create_request_validator(
        restApiId=api_id, name="headersonly", validateRequestBody=False, validateRequestParameters=True
    )["id"]
    ag.put_method(
        restApiId=api_id, resourceId=whoami, httpMethod="GET", authorizationType="NONE",
        requestParameters={_PARAM: True}, requestValidatorId=checker,
    )
    ag.put_integration(restApiId=api_id, resourceId=whoami, httpMethod="GET", type="MOCK",
                       requestTemplates={"application/json": '{"statusCode": 200}'})
    ag.put_method_response(restApiId=api_id, resourceId=whoami, httpMethod="GET", statusCode="200")
    ag.put_integration_response(
        restApiId=api_id, resourceId=whoami, httpMethod="GET", statusCode="200",
        responseTemplates={"application/json": '{"tenant": "$input.params(\'%s\')"}' % _HEADER},
    )
    ag.create_deployment(restApiId=api_id, stageName=_STAGE)
    url = f"{ctx.api_url(api_id, _STAGE)}/whoami"

    _await(ctx, url, {_HEADER: "acme"}, (200, {"tenant": "acme"}))

    missing = (400, {"message": f"Missing required request parameters: [{_HEADER}]"})
    got = _send(ctx, url, {_HEADER: ""})
    assert got == missing, f"an empty {_HEADER} header answered {got!r}, expected {missing!r}"
    got = _send(ctx, url, {})
    assert got == missing, f"no {_HEADER} header answered {got!r}, expected {missing!r}"
    got = _send(ctx, url, {_HEADER: "z"})
    assert got == (200, {"tenant": "z"}), f"a one-character {_HEADER} answered {got!r}"

    ag.update_method(
        restApiId=api_id, resourceId=whoami, httpMethod="GET",
        patchOperations=[{"op": "replace", "path": f"/requestParameters/{_PARAM}", "value": "false"}],
    )
    stored = ag.get_method(restApiId=api_id, resourceId=whoami, httpMethod="GET").get("requestParameters")
    assert stored == {_PARAM: False}, f"GetMethod read requestParameters {stored!r} after the patch"
    ag.create_deployment(restApiId=api_id, stageName=_STAGE)
    _await(ctx, url, {_HEADER: ""}, (200, {"tenant": ""}))


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
