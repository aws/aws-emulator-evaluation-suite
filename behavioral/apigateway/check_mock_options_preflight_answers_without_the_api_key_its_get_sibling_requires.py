"""mock-options-preflight-answers-without-the-api-key-its-get-sibling-requires."""
from __future__ import annotations

import json
import re
import ssl
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "mock-options-preflight-answers-without-the-api-key-its-get-sibling-requires"
GROUP = "cors"
SERVICES = ["apigateway"]

_STAGE = "web"
_JSON = "application/json"
_ORIGIN = "https://example.com"
_ALLOW = {
    "access-control-allow-origin": _ORIGIN,
    "access-control-allow-methods": "GET,OPTIONS",
    "access-control-allow-headers": "content-type,x-api-key",
    "access-control-max-age": "600",
}
_GET_BODY = {"shelf": "stocked"}
_FORBIDDEN = {"message": "Forbidden"}
_ID10 = re.compile(r"[a-z0-9]{10}")  # REST API and API key ids
_ID6TO10 = re.compile(r"[a-z0-9]{6,10}")  # resource and usage plan ids


def _tls(verify) -> ssl.SSLContext:
    """TLS context honouring the runner's ``http_verify`` choice."""
    if verify is False:
        return ssl._create_unverified_context()  # noqa: S323 - the runner's own trust choice
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _call(url: str, method: str, headers: dict, verify):
    """(status, lowercased headers, text) of one request; (None, {}, "") when nothing answered."""
    req = urllib.request.Request(url, method=method, headers=headers)
    try:
        with urllib.request.urlopen(req, context=_tls(verify), timeout=30) as resp:  # noqa: S310
            return resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read().decode()
    except urllib.error.HTTPError as err:
        return err.code, {k.lower(): v for k, v in err.headers.items()}, err.read().decode()
    except OSError:
        return None, {}, ""


def _until(send, want: int, budget_s: float, what: str):
    """Re-send until the answer's status is ``want``; a new stage or key association lags."""
    deadline = time.monotonic() + budget_s
    while True:
        answer = send()
        if answer[0] == want:
            return answer
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} never answered {want} within {budget_s}s: {answer!r}")
        time.sleep(2)


def _json(text: str):
    try:
        return json.loads(text)
    except ValueError:
        return text


def _gone_ok(undo, *not_found: str):
    """Cleanup that raises on any refusal but the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return run_undo


def _remove_api(apigw, api_id: str):
    """DeleteRestApi; it is rate limited, so a 429 backs off (at most 8 tries)."""

    def undo() -> None:
        pause = 2.0
        for attempt in range(8):
            try:
                apigw.delete_rest_api(restApiId=api_id)
                return
            except ClientError as exc:
                code = exc.response["Error"]["Code"]
                if code == "NotFoundException":
                    return
                if code != "TooManyRequestsException" or attempt == 7:
                    raise
            time.sleep(pause)
            pause = min(pause * 2, 30.0)

    return undo


def _remove_plan(apigw, plan_id: str, api_id: str):
    """Detach the stage from the usage plan, then delete the plan."""

    def undo() -> None:
        try:
            apigw.update_usage_plan(usagePlanId=plan_id, patchOperations=[
                {"op": "remove", "path": "/apiStages", "value": f"{api_id}:{_STAGE}"}])
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFoundException":
                raise
        _gone_ok(lambda: apigw.delete_usage_plan(usagePlanId=plan_id), "NotFoundException")()

    return undo


def _mock(apigw, method: dict, *, key_required: bool, template: str, headers: dict) -> None:
    apigw.put_method(**method, authorizationType="NONE", apiKeyRequired=key_required)
    apigw.put_integration(**method, type="MOCK", requestTemplates={_JSON: '{"statusCode": 200}'})
    apigw.put_method_response(
        **method, statusCode="200",
        responseParameters={f"method.response.header.{h}": False for h in headers},
    )
    apigw.put_integration_response(
        **method, statusCode="200", responseTemplates={_JSON: template},
        responseParameters={f"method.response.header.{h}": f"'{v}'" for h, v in headers.items()},
    )


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A mock OPTIONS method answers a CORS preflight without an API key, while its GET sibling with
    apiKeyRequired refuses a keyless call 403 Forbidden and serves the same call carrying the key.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/how-to-cors.html
    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/api-gateway-api-usage-plans.html
    """
    apigw = ctx.client("apigateway")
    api_id = apigw.create_rest_api(
        name=ctx.unique_name("sim2real-keyed-cors-"),
        description="sim2real preflight beside a keyed method",
        endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK},
    )["id"]
    ctx.on_cleanup(_remove_api(apigw, api_id))
    assert isinstance(api_id, str) and _ID10.fullmatch(api_id), (
        f"a REST API id is 10 lowercase alphanumerics, got {api_id!r}"
    )

    root = next(r["id"] for r in apigw.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    assert isinstance(root, str) and _ID6TO10.fullmatch(root), (
        f"a resource id is 6 to 10 lowercase alphanumerics, got {root!r}"
    )
    shelf = apigw.create_resource(restApiId=api_id, parentId=root, pathPart="shelf")["id"]
    assert isinstance(shelf, str) and _ID6TO10.fullmatch(shelf), (
        f"a resource id is 6 to 10 lowercase alphanumerics, got {shelf!r}"
    )
    _mock(apigw, {"restApiId": api_id, "resourceId": shelf, "httpMethod": "GET"},
          key_required=True, template=json.dumps(_GET_BODY),
          headers={"Access-Control-Allow-Origin": _ORIGIN})
    _mock(apigw, {"restApiId": api_id, "resourceId": shelf, "httpMethod": "OPTIONS"},
          key_required=False, template="",
          headers={"-".join(p.capitalize() for p in h.split("-")): v for h, v in _ALLOW.items()})
    apigw.create_deployment(restApiId=api_id, stageName=_STAGE)
    url = f"{ctx.api_url(api_id, _STAGE)}/shelf"
    left = ctx.time_left()
    budget = 150.0 if left is None else max(10.0, min(150.0, (left - 120.0) / 2))

    preflight = {"Origin": _ORIGIN, "Access-Control-Request-Method": "GET",
                 "Access-Control-Request-Headers": "x-api-key"}
    status, headers, text = _until(
        lambda: _call(url, "OPTIONS", preflight, ctx.http_verify), 200, budget, "the preflight")
    got = {h: headers.get(h) for h in _ALLOW}
    assert got == _ALLOW, f"the keyless preflight must carry {_ALLOW!r}, got {got!r}"
    assert text == "", f"the preflight body must be the empty mock template, got {text!r}"

    keyless = {"Origin": _ORIGIN, "Accept": _JSON}
    status, headers, text = _call(url, "GET", keyless, ctx.http_verify)
    assert (status, _json(text)) == (403, _FORBIDDEN), (
        f"a keyless GET on an apiKeyRequired method must be refused 403 {_FORBIDDEN!r}, "
        f"got ({status!r}, {text!r})"
    )
    assert headers.get("x-amzn-errortype") == "ForbiddenException", (
        f"the keyless refusal must name ForbiddenException, got {headers.get('x-amzn-errortype')!r}"
    )
    assert "access-control-allow-origin" not in headers, (
        "the refused GET never reached its integration, so it must carry no Allow-Origin header, "
        f"got {headers.get('access-control-allow-origin')!r}"
    )

    key = apigw.create_api_key(
        name=ctx.unique_name("sim2real-shelf-key-"), enabled=True, tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_gone_ok(lambda k=key["id"]: apigw.delete_api_key(apiKey=k), "NotFoundException"))
    assert isinstance(key["id"], str) and _ID10.fullmatch(key["id"]), (
        f"an API key id is 10 lowercase alphanumerics, got {key['id']!r}"
    )
    value = key.get("value")
    assert isinstance(value, str) and 20 <= len(value) <= 128, (
        f"a generated API key value is a string of 20 to 128 characters, got {value!r}"
    )
    plan = apigw.create_usage_plan(
        name=ctx.unique_name("sim2real-shelf-plan-"), description="sim2real keyed shelf",
        apiStages=[{"apiId": api_id, "stage": _STAGE}], tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_remove_plan(apigw, plan["id"], api_id))
    assert isinstance(plan["id"], str) and _ID6TO10.fullmatch(plan["id"]), (
        f"a usage plan id is 6 to 10 lowercase alphanumerics, got {plan['id']!r}"
    )
    apigw.create_usage_plan_key(usagePlanId=plan["id"], keyId=key["id"], keyType="API_KEY")

    keyed = {**keyless, "x-api-key": value}
    status, headers, text = _until(
        lambda: _call(url, "GET", keyed, ctx.http_verify), 200, budget, "the keyed GET")
    assert _json(text) == _GET_BODY, f"the keyed GET must serve {_GET_BODY!r}, got {text!r}"
    assert headers.get("access-control-allow-origin") == _ORIGIN, (
        f"the served GET must carry Allow-Origin {_ORIGIN!r}, "
        f"got {headers.get('access-control-allow-origin')!r}"
    )

    status, headers, text = _call(url, "OPTIONS", preflight, ctx.http_verify)
    assert (status, {h: headers.get(h) for h in _ALLOW}) == (200, _ALLOW), (
        f"the keyless preflight must answer the same once a key exists, got ({status!r}, {text!r})"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
