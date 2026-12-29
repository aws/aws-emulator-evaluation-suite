"""create-token-with-iam-forged-signature-rejected."""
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

CHECK = "create-token-with-iam-forged-signature-rejected"
GROUP = "auth"
SERVICES = ["sso-oidc"]

_MISMATCH = (
    "The request signature we calculated does not match the signature you provided. Check your "
    "AWS Secret Access Key and signing method. Consult the service documentation for details."
)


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
    """A CreateTokenWithIAM request whose SigV4 signature is zeroed is refused 403
    InvalidSignatureException, while the same request correctly signed reaches grant validation.

    Reference: https://docs.aws.amazon.com/singlesignon/latest/OIDCAPIReference/API_CreateTokenWithIAM.html
    """
    oidc = ctx.client("sso-oidc")
    scope_service = oidc.meta.service_model.signing_name
    url = ctx.service_url(f"https://oidc.{ctx.region}.amazonaws.com") + "/token?aws_iam=t"
    env = ctx.subprocess_env()
    creds = Credentials(env["AWS_ACCESS_KEY_ID"], env["AWS_SECRET_ACCESS_KEY"],
                        env.get("AWS_SESSION_TOKEN"))
    app_arn = (f"arn:aws:sso::{ctx.account}:application/"
               "ssoins-7a3c0e9b5d2f4618/apl-4e8b1d6c0a2f9375")
    body = json.dumps({
        "clientId": app_arn,
        "grantType": "refresh_token",
        "refreshToken": ctx.unique_name("sim2real-unissued-refresh-"),
    }).encode()
    grant_refused = (400, "InvalidGrantException",
                     {"error": "invalid_grant", "error_description": "Invalid refresh token provided"})

    signed = _sigv4_headers(ctx, url, body, creds, scope_service)
    control = _post(ctx, url, body, signed)
    assert control == grant_refused, (
        f"a correctly signed request with a never-issued refresh token answered {control!r}"
    )

    forged = dict(signed)
    auth = forged["Authorization"]
    cut = auth.rindex("Signature=") + len("Signature=")
    assert len(auth) - cut == 64, f"the SigV4 signature has {len(auth) - cut} characters, not 64"
    forged["Authorization"] = auth[:cut] + "0" * 64
    got = _post(ctx, url, body, forged)
    assert got == (403, "InvalidSignatureException", {"message": _MISMATCH}), (
        f"the request with a zeroed signature answered {got!r}"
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
