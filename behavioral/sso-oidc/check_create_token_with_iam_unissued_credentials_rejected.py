"""create-token-with-iam-unissued-credentials-rejected."""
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

CHECK = "create-token-with-iam-unissued-credentials-rejected"
GROUP = "auth"
SERVICES = ["sso-oidc"]

_UNRECOGNIZED = "The security token included in the request is invalid."
_MISMATCH = (
    "The request signature we calculated does not match the signature you provided. Check your "
    "AWS Secret Access Key and signing method. Consult the service documentation for details."
)
# AWS's published example credentials: a key pair no account was ever issued.
_EXAMPLE_KEY_ID = "AKIAIOSFODNN7EXAMPLE"
_EXAMPLE_SECRET = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"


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
    """CreateTokenWithIAM signed with a never-issued access key is 403 UnrecognizedClientException,
    and signed with the caller's key but a wrong secret is 403 InvalidSignatureException.

    Reference: https://docs.aws.amazon.com/singlesignon/latest/OIDCAPIReference/API_CreateTokenWithIAM.html
    """
    oidc = ctx.client("sso-oidc")
    scope_service = oidc.meta.service_model.signing_name
    url = ctx.service_url(f"https://oidc.{ctx.region}.amazonaws.com") + "/token?aws_iam=t"
    env = ctx.subprocess_env()
    session_token = env.get("AWS_SESSION_TOKEN")
    issued = Credentials(env["AWS_ACCESS_KEY_ID"], env["AWS_SECRET_ACCESS_KEY"], session_token)
    app_arn = (f"arn:aws:sso::{ctx.account}:application/"
               "ssoins-2b9e6f0c3d7a1548/apl-9c1f5a7e3b0d2864")
    body = json.dumps({
        "clientId": app_arn,
        "grantType": "refresh_token",
        "refreshToken": ctx.unique_name("sim2real-unissued-refresh-"),
    }).encode()
    grant_refused = (400, "InvalidGrantException",
                     {"error": "invalid_grant", "error_description": "Invalid refresh token provided"})

    control = _post(ctx, url, body, _sigv4_headers(ctx, url, body, issued, scope_service))
    assert control == grant_refused, (
        f"the request signed with the caller's own credentials answered {control!r}"
    )

    unknown = Credentials(_EXAMPLE_KEY_ID, _EXAMPLE_SECRET)
    got = _post(ctx, url, body, _sigv4_headers(ctx, url, body, unknown, scope_service))
    assert got == (403, "UnrecognizedClientException", {"message": _UNRECOGNIZED}), (
        f"the request signed with a never-issued access key answered {got!r}"
    )

    wrong_secret = Credentials(env["AWS_ACCESS_KEY_ID"], _EXAMPLE_SECRET, session_token)
    got = _post(ctx, url, body, _sigv4_headers(ctx, url, body, wrong_secret, scope_service))
    assert got == (403, "InvalidSignatureException", {"message": _MISMATCH}), (
        f"the request signed with the caller's key id and a wrong secret answered {got!r}"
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
            "the SDK-signed request sent after the refusals was accepted for a never-issued refresh token"
        )
    assert again == (400, "InvalidGrantException", "Invalid refresh token provided"), (
        f"the SDK-signed request sent after the refusals answered {again!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
