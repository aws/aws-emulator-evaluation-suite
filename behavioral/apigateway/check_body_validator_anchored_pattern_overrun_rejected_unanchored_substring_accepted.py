"""body-validator-anchored-pattern-overrun-rejected-unanchored-substring-accepted."""
from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "body-validator-anchored-pattern-overrun-rejected-unanchored-substring-accepted"
GROUP = "request-validation"
SERVICES = ["apigateway"]

_STAGE = "match"
_SCHEMA = {
    "$schema": "http://json-schema.org/draft-04/schema#",
    "type": "object",
    "required": ["serial", "region"],
    "properties": {
        "serial": {"type": "string", "pattern": "[0-9]{3}"},
        "region": {"type": "string", "pattern": "^[A-Z]{2}$"},
    },
}
_SERVED = '{"tracker": "filed"}'
_REFUSED = {"message": "Invalid request body"}
_REACHED = "Method response body after transformations"
_MISMATCH = "Request body does not match model schema for content type application/json: "


def _context(verify) -> ssl.SSLContext:
    """The TLS context the runner's ``http_verify`` asks for."""
    if verify is False:
        return ssl._create_unverified_context()  # noqa: S323 - the runner's own trust choice
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _send(url: str, payload: str, verify) -> tuple[int, str]:
    request = urllib.request.Request(
        url, data=payload.encode(), method="POST", headers={"Content-Type": "application/json"}
    )
    try:
        with urllib.request.urlopen(request, context=_context(verify), timeout=30) as resp:  # noqa: S310
            return resp.status, resp.read().decode()
    except urllib.error.HTTPError as err:
        return err.code, err.read().decode()


def _settled(url: str, payload: str, verify, status: int, budget_s: float = 120.0):
    """POST until the new stage answers ``status``, then return that answer."""
    deadline = time.monotonic() + budget_s
    while True:
        answer = _send(url, payload, verify)
        if answer[0] == status or time.monotonic() > deadline:
            return answer
        time.sleep(2)


def _drop_api(apigw, api_id: str):
    def undo() -> None:
        try:
            apigw.delete_rest_api(restApiId=api_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFoundException":
                raise

    return undo


def _payload(region: str) -> str:
    """A serial whose three digits sit inside letters, beside the region code under test."""
    return json.dumps({"serial": "kx481zq", "region": region})


def _reasons(log: str) -> list[str]:
    return [line.split(_MISMATCH, 1)[1].strip() for line in log.splitlines() if _MISMATCH in line]


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """JSON Schema patterns search rather than match: an unanchored pattern accepts digits inside
    letters, while an anchored two-letter pattern refuses three letters with 400 before the mock.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/models-mappings-models.html
    """
    apigw = ctx.client("apigateway")
    api_id = apigw.create_rest_api(
        name=ctx.unique_name("sim2real-pattern-"),
        endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK},
    )["id"]
    ctx.on_cleanup(_drop_api(apigw, api_id))

    apigw.create_model(restApiId=api_id, name="Tracker", contentType="application/json",
                       schema=json.dumps(_SCHEMA))
    checker = apigw.create_request_validator(
        restApiId=api_id, name="body", validateRequestBody=True, validateRequestParameters=False
    )["id"]
    root = [r["id"] for r in apigw.get_resources(restApiId=api_id)["items"] if r["path"] == "/"][0]
    leaf = apigw.create_resource(restApiId=api_id, parentId=root, pathPart="trackers")["id"]
    method = {"restApiId": api_id, "resourceId": leaf, "httpMethod": "POST"}
    apigw.put_method(**method, authorizationType="NONE", requestValidatorId=checker,
                     requestModels={"application/json": "Tracker"})
    apigw.put_integration(**method, type="MOCK",
                          requestTemplates={"application/json": '{"statusCode": 200}'})
    apigw.put_method_response(**method, statusCode="200")
    apigw.put_integration_response(**method, statusCode="200",
                                   responseTemplates={"application/json": _SERVED})

    full = apigw.test_invoke_method(**method, body=_payload("NO"),
                                    headers={"Content-Type": "application/json"})
    assert (full["status"], full.get("body")) == (200, _SERVED), (
        f"an embedded serial with region 'NO' was answered {full['status']} {full.get('body')!r}"
    )
    assert _REACHED in full.get("log", ""), (
        f"the accepted test invoke never reached the integration: {full.get('log', '')[-300:]!r}"
    )
    over = apigw.test_invoke_method(**method, body=_payload("NOR"),
                                    headers={"Content-Type": "application/json"})
    assert (over["status"], json.loads(over.get("body") or "{}")) == (400, _REFUSED), (
        f"region 'NOR', past the anchored pattern, was answered {over['status']} "
        f"{over.get('body')!r}"
    )
    assert _REACHED not in over.get("log", ""), (
        f"the refused test invoke still reached the integration: {over.get('log', '')[-300:]!r}"
    )
    expected = '[ECMA 262 regex "^[A-Z]{2}$" does not match input string "NOR"]'
    assert _reasons(over.get("log", "")) == [expected], (
        f"the refused test invoke logged {_reasons(over.get('log', ''))!r}, expected [{expected!r}]"
    )

    apigw.create_deployment(restApiId=api_id, stageName=_STAGE)
    url = f"{ctx.api_url(api_id, _STAGE)}/trackers"
    served = _settled(url, _payload("NO"), ctx.http_verify, 200)
    assert served == (200, _SERVED), f"the stage answered an embedded serial with region 'NO' with {served!r}"
    refused = _settled(url, _payload("NOR"), ctx.http_verify, 400)
    assert refused[0] == 400 and json.loads(refused[1]) == _REFUSED, (
        f"the stage answered region 'NOR', past the anchored pattern, with {refused!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
