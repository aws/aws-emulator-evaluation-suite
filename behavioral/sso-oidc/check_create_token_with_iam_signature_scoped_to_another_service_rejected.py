"""create-token-with-iam-signature-scoped-to-another-service-rejected."""
from __future__ import annotations

import json
import ssl
import urllib.error
import urllib.request

from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-token-with-iam-signature-scoped-to-another-service-rejected"
GROUP = "auth"
SERVICES = ["sso-oidc"]

_WRONG_SCOPE = "Credential should be scoped to correct service: 'awsssooidc'. "


def _ssl_context(verify):
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _post(ctx, url: str, body: bytes, headers: dict) -> tuple[int, str, dict]:
    """(status, error type named by x-amzn-ErrorType, JSON body) of one POST."""
    req = urllib.request.Request(url, data=body, method="POST", headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=30, context=_ssl_context(ctx.http_verify)) as resp:
            status, hdrs, raw = resp.status, resp.headers, resp.read()
    except urllib.error.HTTPError as err:
        status, hdrs, raw = err.code, err.headers, err.read()
    error_type = (hdrs.get("x-amzn-ErrorType") or "").split(":", 1)[0]
    return status, error_type, json.loads(raw or b"{}")


def _sigv4_headers(ctx, url: str, body: bytes, creds: Credentials, scope_service: str) -> dict:
    req = AWSRequest(method="POST", url=url, data=body, headers={"Content-Type": "application/json"})
    SigV4Auth(creds, scope_service, ctx.region).add_auth(req)
    return dict(req.headers.items())


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A CreateTokenWithIAM request signed with valid credentials scoped to another service's
    signing name is 403 InvalidSignatureException; the same request scoped to sso-oauth is admitted.

    Reference: https://docs.aws.amazon.com/singlesignon/latest/OIDCAPIReference/API_CreateTokenWithIAM.html
    """
    oidc = ctx.client("sso-oidc")
    scope_service = oidc.meta.service_model.signing_name
    assert scope_service == "sso-oauth", f"the sso-oidc signing name is {scope_service!r}"
    url = ctx.service_url(f"https://oidc.{ctx.region}.amazonaws.com") + "/token?aws_iam=t"
    env = ctx.subprocess_env()
    creds = Credentials(env["AWS_ACCESS_KEY_ID"], env["AWS_SECRET_ACCESS_KEY"],
                        env.get("AWS_SESSION_TOKEN"))
    app_arn = (f"arn:aws:sso::{ctx.account}:application/"
               "ssoins-5d0a8c2e6f1b7349/apl-3a7d9e1b5c0f8262")
    body = json.dumps({
        "clientId": app_arn,
        "grantType": "refresh_token",
        "refreshToken": ctx.unique_name("sim2real-unissued-refresh-"),
    }).encode()
    grant_refused = (400, "InvalidGrantException",
                     {"error": "invalid_grant", "error_description": "Invalid refresh token provided"})

    control = _post(ctx, url, body, _sigv4_headers(ctx, url, body, creds, scope_service))
    assert control == grant_refused, (
        f"the request scoped to {scope_service!r} answered {control!r}"
    )

    got = _post(ctx, url, body, _sigv4_headers(ctx, url, body, creds, "sso"))
    assert got == (403, "InvalidSignatureException", {"message": _WRONG_SCOPE}), (
        f"the request scoped to the 'sso' signing name answered {got!r}"
    )

    try:
        oidc.create_token_with_iam(
            clientId=app_arn,
            grantType="refresh_token",
            refreshToken=json.loads(body)["refreshToken"],
        )
    except ClientError as err:
        again = (err.response["ResponseMetadata"]["HTTPStatusCode"], err.response["Error"]["Code"],
                 err.response["Error"]["Message"])
    else:
        raise AssertionError(
            "the SDK-signed request sent after the refusal was accepted for a never-issued refresh token"
        )
    assert again == (400, "InvalidGrantException", "Invalid refresh token provided"), (
        f"the SDK-signed request sent after the refusal answered {again!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
