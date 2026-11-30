"""iam-authorized-mock-options-refuses-unsigned-preflight."""
from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.request

from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "iam-authorized-mock-options-refuses-unsigned-preflight"
GROUP = "cors"
SERVICES = ["apigateway"]

SITE = "https://shop.example.com"
GRANT = {
    "Access-Control-Allow-Origin": SITE,
    "Access-Control-Allow-Methods": "GET,OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type,X-Request-Tag",
}
ASK = {
    "Origin": SITE,
    "Access-Control-Request-Method": "GET",
    "Access-Control-Request-Headers": "x-request-tag",
}
ITEM_BODY = '{"item":"widget"}'


def _teardown(undo, *not_found):
    """Run ``undo()``; only the resource's own not-found codes count as already gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _remove_api(apigw, api_id):
    """DeleteRestApi is rate limited per account, so a 429 waits with backoff, a bounded number of times."""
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


def _tls(ctx):
    verify = ctx.http_verify
    if verify is False:
        return ssl._create_unverified_context()  # noqa: S323 - the target's own trust choice
    if isinstance(verify, str):
        return ssl.create_default_context(cafile=verify)
    return ssl.create_default_context()


def _send(ctx, method, url, headers):
    """(status, lower-cased headers, body text) of one HTTP exchange; an HTTP error is an answer."""
    req = urllib.request.Request(url, method=method, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=20, context=_tls(ctx)) as resp:  # noqa: S310
            return resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read().decode()
    except urllib.error.HTTPError as exc:
        return exc.code, {k.lower(): v for k, v in exc.headers.items()}, exc.read().decode()


def _signed(ctx, method, url, headers):
    """Headers for ``url`` with a SigV4 execute-api signature from the run's own keys."""
    env = ctx.subprocess_env()
    creds = Credentials(env["AWS_ACCESS_KEY_ID"], env["AWS_SECRET_ACCESS_KEY"],
                        env.get("AWS_SESSION_TOKEN"))
    req = AWSRequest(method=method, url=url, headers=dict(headers))
    SigV4Auth(creds, "execute-api", ctx.region).add_auth(req)
    return dict(req.headers.items())


def _await(ctx, method, url, headers, want_status, what):
    """Re-send until ``want_status`` answers: a new deployment reaches the edge asynchronously."""
    deadline = time.monotonic() + 120
    while True:
        status, hdrs, body = _send(ctx, method, url, headers)
        if status == want_status:
            return status, hdrs, body
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: wanted {want_status}, last answer {(status, body[:300])!r}")
        time.sleep(2)


def _cors(hdrs):
    return {k: v for k, v in hdrs.items() if k.startswith("access-control-")}


def _mock(apigw, api_id, res, verb, auth, body, header_values):
    apigw.put_method(restApiId=api_id, resourceId=res, httpMethod=verb, authorizationType=auth)
    apigw.put_integration(restApiId=api_id, resourceId=res, httpMethod=verb, type="MOCK",
                          requestTemplates={"application/json": '{"statusCode": 200}'})
    apigw.put_method_response(
        restApiId=api_id, resourceId=res, httpMethod=verb, statusCode="200",
        responseParameters={f"method.response.header.{h}": False for h in header_values},
    )
    apigw.put_integration_response(
        restApiId=api_id, resourceId=res, httpMethod=verb, statusCode="200", selectionPattern="",
        responseParameters={f"method.response.header.{h}": f"'{v}'"
                            for h, v in header_values.items()},
        responseTemplates={"application/json": body},
    )


@tags("axis:rejection", "cap:c3", "cap:c7", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A MOCK OPTIONS method that requires IAM authorization refuses a browser's unsigned preflight
    with 403 and no CORS grant, serves the grant to a signed OPTIONS, and serves the unsigned
    preflight once its authorization is NONE again.
    """
    apigw = ctx.client("apigateway")
    api_id = apigw.create_rest_api(
        name=ctx.unique_name("sim2real-preflight-iam-"), description="sim2real preflight auth",
        endpointConfiguration={"types": ["REGIONAL"]}, tags={"sim2real": CHECK},
    )["id"]
    ctx.on_cleanup(lambda: _remove_api(apigw, api_id))
    root = next(r["id"] for r in apigw.get_resources(restApiId=api_id)["items"] if r["path"] == "/")

    made = {}
    for part in ("guarded", "open"):
        rid = apigw.create_resource(restApiId=api_id, parentId=root, pathPart=part)["id"]
        ctx.on_cleanup(_teardown(lambda r=rid: apigw.delete_resource(restApiId=api_id, resourceId=r),
                                 "NotFoundException"))
        made[part] = rid
    _mock(apigw, api_id, made["guarded"], "OPTIONS", "AWS_IAM", "", GRANT)
    _mock(apigw, api_id, made["guarded"], "GET", "NONE", ITEM_BODY,
          {"Access-Control-Allow-Origin": SITE})
    _mock(apigw, api_id, made["open"], "OPTIONS", "NONE", "", GRANT)

    stage = "live"
    apigw.create_deployment(restApiId=api_id, stageName=stage)
    ctx.on_cleanup(_teardown(lambda: apigw.delete_stage(restApiId=api_id, stageName=stage),
                             "NotFoundException"))
    base = ctx.rest_api_url(api_id, stage)
    guarded, open_url = f"{base}/guarded", f"{base}/open"
    grant = {k.lower(): v for k, v in GRANT.items()}

    # Positive control: the twin preflight with no authorization is answered with the grant.
    status, hdrs, body = _await(ctx, "OPTIONS", open_url, ASK, 200, "the open preflight")
    assert (body, _cors(hdrs)) == ("", grant), (
        f"the open preflight must carry exactly the MOCK grant, got {(body, _cors(hdrs))!r}"
    )

    status, hdrs, body = _send(ctx, "OPTIONS", guarded, ASK)
    assert (status, json.loads(body)) == (403, {"message": "Missing Authentication Token"}), (
        f"an unsigned preflight to an AWS_IAM OPTIONS method: want 403 Missing Authentication "
        f"Token, got {(status, body)!r}"
    )
    assert _cors(hdrs) == {}, f"the refused preflight must carry no CORS grant, got {_cors(hdrs)!r}"

    # The refusal is the OPTIONS method's own: the unauthenticated GET on that path still serves.
    status, hdrs, body = _send(ctx, "GET", guarded, {"Origin": SITE})
    assert (status, json.loads(body)) == (200, json.loads(ITEM_BODY)), (
        f"the GET beside the guarded OPTIONS must be served, got {(status, body)!r}"
    )

    status, hdrs, body = _send(ctx, "OPTIONS", guarded, _signed(ctx, "OPTIONS", guarded, ASK))
    assert (status, body, _cors(hdrs)) == (200, "", grant), (
        f"a signed OPTIONS must be served the MOCK grant, got {(status, body, _cors(hdrs))!r}"
    )

    apigw.update_method(
        restApiId=api_id, resourceId=made["guarded"], httpMethod="OPTIONS",
        patchOperations=[{"op": "replace", "path": "/authorizationType", "value": "NONE"}],
    )
    method = apigw.get_method(restApiId=api_id, resourceId=made["guarded"], httpMethod="OPTIONS")
    assert method["authorizationType"] == "NONE", (
        f"GetMethod must read back authorizationType NONE, got {method['authorizationType']!r}"
    )
    apigw.create_deployment(restApiId=api_id, stageName=stage)
    status, hdrs, body = _await(ctx, "OPTIONS", guarded, ASK, 200, "the reopened preflight")
    assert (body, _cors(hdrs)) == ("", grant), (
        f"the reopened preflight must carry exactly the MOCK grant, got {(body, _cors(hdrs))!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
