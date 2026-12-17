"""identity-access-key-renders-the-sigv4-signing-key."""
from __future__ import annotations

import json
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "identity-access-key-renders-the-sigv4-signing-key"
GROUP = "mapping-templates"
SERVICES = ["apigateway"]

_STAGE = "live"
_TEMPLATE = '{"seen": "$context.identity.accessKey"}'
_ALNUM = set("abcdefghijklmnopqrstuvwxyz0123456789")


def _short_id(value) -> bool:
    """API Gateway's 6- to 10-character lower-case alphanumeric identifier."""
    return isinstance(value, str) and 6 <= len(value) <= 10 and set(value) <= _ALNUM


def _gone_ok(fn, *missing: str):
    """A cleanup running fn() that treats only the resource's not-found codes as done."""

    def undo() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") not in missing:
                raise

    return undo


def _delete_api(apigw, api_id: str, ctx) -> None:
    """DeleteRestApi, backing off while the per-account delete pacing answers 429."""
    pause = 5.0
    for _ in range(10):
        try:
            apigw.delete_rest_api(restApiId=api_id)
            return
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code")
            if code == "NotFoundException":
                return
            if code != "TooManyRequestsException" or (ctx.time_left() or 900.0) < pause + 5:
                raise
        # poll-interval: DeleteRestApi is paced per account, so the retry backs off
        time.sleep(pause)
        pause = min(pause * 2, 30.0)
    raise AssertionError(f"DeleteRestApi still answered 429 for {api_id!r} after 10 attempts")


def _retire_plan(apigw, plan_id: str, api_id: str) -> None:
    """A usage plan is deletable only once no API stage is attached, so detach the stage first."""
    attached = apigw.get_usage_plan(usagePlanId=plan_id).get("apiStages", [])
    if any(s["apiId"] == api_id and s["stage"] == _STAGE for s in attached):
        apigw.update_usage_plan(
            usagePlanId=plan_id,
            patchOperations=[{"op": "remove", "path": "/apiStages", "value": f"{api_id}:{_STAGE}"}],
        )
    apigw.delete_usage_plan(usagePlanId=plan_id)


def _mock_get(apigw, api_id: str, parent: str, part: str, auth: str, key_required: bool) -> str:
    """A GET resource whose MOCK integration answers 200 through the accessKey template."""
    rid = apigw.create_resource(restApiId=api_id, parentId=parent, pathPart=part)["id"]
    apigw.put_method(
        restApiId=api_id, resourceId=rid, httpMethod="GET",
        authorizationType=auth, apiKeyRequired=key_required,
    )
    apigw.put_integration(
        restApiId=api_id, resourceId=rid, httpMethod="GET", type="MOCK",
        requestTemplates={"application/json": '{"statusCode": 200}'},
    )
    apigw.put_method_response(restApiId=api_id, resourceId=rid, httpMethod="GET", statusCode="200")
    apigw.put_integration_response(
        restApiId=api_id, resourceId=rid, httpMethod="GET", statusCode="200",
        responseTemplates={"application/json": _TEMPLATE},
    )
    return rid


def _get(ctx, url: str, headers: dict):
    """(status, body) of a GET to the stage."""
    resp = requests.get(url, headers=headers, timeout=30, verify=ctx.http_verify)
    return resp.status_code, resp.text


def _sigv4_headers(ctx, url: str) -> tuple[dict, str]:
    """SigV4 headers for a GET to ``url`` (service execute-api) and the key id that signed it."""
    from botocore.auth import SigV4Auth
    from botocore.awsrequest import AWSRequest
    from botocore.credentials import Credentials

    env = ctx.subprocess_env()
    key_id, secret = env.get("AWS_ACCESS_KEY_ID"), env.get("AWS_SECRET_ACCESS_KEY")
    assert key_id and secret, "the run's environment carried no key pair to sign the stage call"
    req = AWSRequest(method="GET", url=url, headers={"Accept": "application/json"})
    creds = Credentials(key_id, secret, env.get("AWS_SESSION_TOKEN"))
    SigV4Auth(creds, "execute-api", ctx.region).add_auth(req)
    return dict(req.headers.items()), key_id


def _until_200(fn, ctx, what: str):
    """fn() until it answers 200; a fresh deployment and usage plan take effect asynchronously."""
    deadline = time.monotonic() + max(15.0, min(240.0, (ctx.time_left() or 900.0) - 90))
    while True:
        status, body = fn()
        if status == 200:
            return body
        if time.monotonic() >= deadline:
            raise AssertionError(f"{what} never answered 200; last status {status!r}: {body[:200]!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """On an AWS_IAM method, $context.identity.accessKey renders the key id that signed the
    request; on a NONE method called with an API key it renders empty, and unsigned is refused.
    """
    apigw = ctx.client("apigateway")
    api = apigw.create_rest_api(
        name=ctx.unique_name("sim2real-akid-"),
        endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK},
    )
    api_id = api["id"]
    ctx.on_cleanup(lambda aid=api_id: _delete_api(apigw, aid, ctx))
    assert _short_id(api_id), f"CreateRestApi id has an unexpected shape (length {len(api_id)})"

    root = apigw.get_resources(restApiId=api_id)["items"][0]["id"]
    _mock_get(apigw, api_id, root, "signed", "AWS_IAM", False)
    _mock_get(apigw, api_id, root, "keyed", "NONE", True)
    deployment = apigw.create_deployment(restApiId=api_id, stageName=_STAGE)
    assert _short_id(deployment["id"]), "CreateDeployment id has an unexpected shape"

    key = apigw.create_api_key(
        name=ctx.unique_name("sim2real-akid-key-"), enabled=True, tags={"sim2real": CHECK}
    )
    key_ref = key["id"]
    ctx.on_cleanup(_gone_ok(lambda k=key_ref: apigw.delete_api_key(apiKey=k), "NotFoundException"))
    assert _short_id(key_ref), "CreateApiKey id has an unexpected shape"
    plan = apigw.create_usage_plan(
        name=ctx.unique_name("sim2real-akid-plan-"),
        apiStages=[{"apiId": api_id, "stage": _STAGE}],
        tags={"sim2real": CHECK},
    )
    plan_id = plan["id"]
    ctx.on_cleanup(_gone_ok(lambda p=plan_id: _retire_plan(apigw, p, api_id), "NotFoundException"))
    assert _short_id(plan_id), "CreateUsagePlan id has an unexpected shape"
    apigw.create_usage_plan_key(usagePlanId=plan_id, keyId=key_ref, keyType="API_KEY")

    base = ctx.api_url(api_id, _STAGE)
    signed_url = f"{base}/signed"
    keyed_url = f"{base}/keyed"

    def signed_call():
        headers, _ = _sigv4_headers(ctx, signed_url)
        return _get(ctx, signed_url, headers)

    body = _until_200(signed_call, ctx, "the SigV4-signed GET to the AWS_IAM method")
    _, signer = _sigv4_headers(ctx, signed_url)
    rendered = json.loads(body).get("seen")
    matches = rendered == signer
    assert matches, (
        f"$context.identity.accessKey equals the signing key id: {matches}; "
        f"rendered {len(rendered or '')} characters"
    )

    status, text = _get(ctx, signed_url, {"Accept": "application/json"})
    assert (status, json.loads(text)) == (403, {"message": "Missing Authentication Token"}), (
        f"an unsigned GET to the AWS_IAM method answered {status!r}: {text[:200]!r}"
    )

    status, text = _get(ctx, keyed_url, {"Accept": "application/json"})
    assert (status, json.loads(text)) == (403, {"message": "Forbidden"}), (
        f"a GET without an API key to the key-required method answered {status!r}: {text[:200]!r}"
    )

    key_value = apigw.get_api_key(apiKey=key_ref, includeValue=True)["value"]
    keyed = _until_200(
        lambda: _get(ctx, keyed_url, {"Accept": "application/json", "x-api-key": key_value}),
        ctx, "the API-key GET to the NONE method",
    )
    assert json.loads(keyed) == {"seen": ""}, (
        f"the NONE method rendered accessKey as {len(json.loads(keyed).get('seen', ''))} characters"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
