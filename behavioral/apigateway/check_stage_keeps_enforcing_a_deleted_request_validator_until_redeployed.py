"""stage-keeps-enforcing-a-deleted-request-validator-until-redeployed."""
from __future__ import annotations

import http.client
import json
import re
import ssl
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "stage-keeps-enforcing-a-deleted-request-validator-until-redeployed"
GROUP = "deployments"
SERVICES = ["apigateway"]

STAGE = "snap"
PASSED = '{"queued": true}'
BODY_REFUSAL = {"message": "Invalid request body"}
NO_VALIDATOR = "Invalid Request Validator identifier specified"
MINTED_ID = re.compile(r"[a-z0-9]{6,10}")
PARCEL_SCHEMA = json.dumps({
    "$schema": "http://json-schema.org/draft-04/schema#",
    "type": "object",
    "required": ["weight"],
    "properties": {"weight": {"type": "integer", "minimum": 1}},
})


def _tls(verify):
    """An SSL context that honours ``ctx.http_verify`` (True, False or a CA bundle path)."""
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _post(ctx, url: str, payload: dict):
    """POST ``payload`` as JSON; (status, text), or (None, reason) when no answer came back."""
    req = urllib.request.Request(
        url, data=json.dumps(payload).encode(), method="POST",
        headers={"Content-Type": "application/json"},
    )
    try:
        with urllib.request.urlopen(req, timeout=20, context=_tls(ctx.http_verify)) as resp:
            return resp.status, resp.read().decode()
    except urllib.error.HTTPError as err:
        return err.code, err.read().decode()
    except (OSError, http.client.HTTPException) as err:
        return None, repr(err)


def _poll(ctx, url: str, payload: dict, want: int, what: str):
    """POST until the stage answers ``want`` (a new or redeployed stage may answer otherwise first)."""
    left = ctx.time_left()
    left = 240.0 if left is None else left
    deadline = time.monotonic() + max(10.0, min(180.0, left - 60.0))
    while True:
        status, text = _post(ctx, url, payload)
        if status == want:
            return status, text
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: the stage still answered {status!r} {text[:200]!r}")
        time.sleep(2)


def _refusal_once_gone(fn):
    """(code, message) once ``fn`` is refused; a read still succeeding at the deadline fails."""
    deadline = time.monotonic() + 60
    while True:
        try:
            got = fn()
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
        if time.monotonic() > deadline:
            raise AssertionError(f"the deleted validator still reads back as {got!r}")
        time.sleep(2)


def _paced(fn):
    """Run ``fn``, backing off only on the account's control-plane rate refusal (bounded)."""
    for attempt in range(8):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "TooManyRequestsException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 20))


def _remove_api(ag, api_id: str):
    def undo() -> None:
        try:
            _paced(lambda: ag.delete_rest_api(restApiId=api_id))
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFoundException":
                raise

    return undo


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:control", "plane:data")
def run(ctx) -> None:
    """A deployed stage keeps refusing an invalid body through the request validator its
    deployment captured after that validator is detached and deleted from the API; only a new
    deployment lets the same body through.
    """
    ag = ctx.client("apigateway")
    api_id = ag.create_rest_api(
        name=ctx.unique_name("sim2real-valsnap-"),
        endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK},
    )["id"]
    ctx.on_cleanup(_remove_api(ag, api_id))
    assert re.fullmatch(r"[a-z0-9]{10}", api_id), f"CreateRestApi minted id {api_id!r}"

    root = next(r["id"] for r in ag.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    parcels = ag.create_resource(restApiId=api_id, parentId=root, pathPart="parcels")["id"]
    assert MINTED_ID.fullmatch(root), f"the root resource id has form {root!r}"
    assert MINTED_ID.fullmatch(parcels), f"CreateResource minted id {parcels!r}"
    ag.create_model(restApiId=api_id, name="Parcel", contentType="application/json",
                    schema=PARCEL_SCHEMA)
    validator = ag.create_request_validator(
        restApiId=api_id, name="bodyonly", validateRequestBody=True,
        validateRequestParameters=False,
    )["id"]
    assert MINTED_ID.fullmatch(validator), f"CreateRequestValidator minted id {validator!r}"
    ag.put_method(
        restApiId=api_id, resourceId=parcels, httpMethod="POST", authorizationType="NONE",
        requestValidatorId=validator, requestModels={"application/json": "Parcel"},
    )
    ag.put_integration(
        restApiId=api_id, resourceId=parcels, httpMethod="POST", type="MOCK",
        requestTemplates={"application/json": '{"statusCode": 200}'},
    )
    ag.put_method_response(restApiId=api_id, resourceId=parcels, httpMethod="POST",
                           statusCode="200")
    ag.put_integration_response(
        restApiId=api_id, resourceId=parcels, httpMethod="POST", statusCode="200",
        responseTemplates={"application/json": PASSED},
    )
    first = _paced(lambda: ag.create_deployment(restApiId=api_id, stageName=STAGE))["id"]
    assert MINTED_ID.fullmatch(first), f"CreateDeployment minted id {first!r}"

    url = f"{ctx.api_url(api_id, STAGE)}/parcels"
    valid, invalid = {"weight": 3}, {"weight": "heavy"}
    ok = _poll(ctx, url, valid, 200, "a body the Parcel model admits")
    assert ok == (200, PASSED), f"a valid parcel got {ok!r}, expected (200, {PASSED!r})"
    status, text = _post(ctx, url, invalid)
    assert (status, json.loads(text)) == (400, BODY_REFUSAL), (
        f"an invalid parcel got {status!r} {text[:200]!r}, expected 400 {BODY_REFUSAL!r}"
    )

    ag.update_method(
        restApiId=api_id, resourceId=parcels, httpMethod="POST",
        patchOperations=[{"op": "replace", "path": "/requestValidatorId", "value": ""}],
    )
    method = ag.get_method(restApiId=api_id, resourceId=parcels, httpMethod="POST")
    assert "requestValidatorId" not in method, (
        f"GetMethod still names a validator after the detach: {method.get('requestValidatorId')!r}"
    )
    ag.delete_request_validator(restApiId=api_id, requestValidatorId=validator)
    gone = _refusal_once_gone(
        lambda: ag.get_request_validator(restApiId=api_id, requestValidatorId=validator)
    )
    assert gone == ("NotFoundException", NO_VALIDATOR), (
        f"GetRequestValidator on the deleted validator answered {gone!r}"
    )

    status, text = _post(ctx, url, invalid)
    assert (status, json.loads(text)) == (400, BODY_REFUSAL), (
        f"with the validator deleted but no redeploy, the invalid parcel got {status!r} "
        f"{text[:200]!r}, expected the deployed 400 {BODY_REFUSAL!r}"
    )
    stage = ag.get_stage(restApiId=api_id, stageName=STAGE)
    assert stage["deploymentId"] == first, (
        f"the stage moved off its deployment without a redeploy: {stage['deploymentId']!r}"
    )

    second = _paced(lambda: ag.create_deployment(restApiId=api_id, stageName=STAGE))["id"]
    assert MINTED_ID.fullmatch(second), f"the redeploy minted id {second!r}"
    assert second != first, f"the redeploy reused deployment id {second!r}"
    passed = _poll(ctx, url, invalid, 200, "the invalid parcel after the redeploy")
    assert passed == (200, PASSED), (
        f"after the redeploy the invalid parcel got {passed!r}, expected (200, {PASSED!r})"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
