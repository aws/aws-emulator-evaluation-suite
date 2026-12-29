"""create-token-forged-signature-rejected-though-unsigned-admitted."""
from __future__ import annotations

import json
import ssl
import urllib.error
import urllib.request

from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials

from behavioral_harness import tags

CHECK = "create-token-forged-signature-rejected-though-unsigned-admitted"
GROUP = "auth"
SERVICES = ["sso-oidc"]

_MISMATCH = (
    "The request signature we calculated does not match the signature you provided. Check your "
    "AWS Secret Access Key and signing method. Consult the service documentation for details."
)
_DEVICE_GRANT = "urn:ietf:params:oauth:grant-type:device_code"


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
    """CreateToken needs no signature: unsigned, it answers an unknown device code with the OAuth
    invalid_grant body, yet a zeroed SigV4 signature on the same request is 403 InvalidSignatureException.

    Reference: https://docs.aws.amazon.com/singlesignon/latest/OIDCAPIReference/API_CreateToken.html
    """
    oidc = ctx.client("sso-oidc")
    scope_service = oidc.meta.service_model.signing_name
    url = ctx.service_url(f"https://oidc.{ctx.region}.amazonaws.com") + "/token"
    env = ctx.subprocess_env()
    creds = Credentials(env["AWS_ACCESS_KEY_ID"], env["AWS_SECRET_ACCESS_KEY"],
                        env.get("AWS_SESSION_TOKEN"))
    client = oidc.register_client(
        clientName=ctx.unique_name("sim2real-behav-oidc-sig-"), clientType="public",
    )
    for field in ("clientId", "clientSecret"):
        value = client.get(field)
        assert isinstance(value, str) and value, f"RegisterClient returned {field} {value!r}"
    assert client["clientId"] != client["clientSecret"], "RegisterClient returned the id as the secret"
    issued, expires = client.get("clientIdIssuedAt"), client.get("clientSecretExpiresAt")
    assert isinstance(issued, int) and isinstance(expires, int) and expires > issued > 0, (
        f"RegisterClient returned clientIdIssuedAt {issued!r} and clientSecretExpiresAt {expires!r}"
    )
    body = json.dumps({
        "clientId": client["clientId"],
        "clientSecret": client["clientSecret"],
        "grantType": _DEVICE_GRANT,
        "deviceCode": ctx.unique_name("sim2real-unissued-device-code-"),
    }).encode()
    grant_refused = (400, "InvalidGrantException",
                     {"error": "invalid_grant", "error_description": "Invalid device code provided"})

    unsigned = _post(ctx, url, body, {"Content-Type": "application/json"})
    assert unsigned == grant_refused, (
        f"the unsigned request for a never-issued device code answered {unsigned!r}"
    )
    signed = _sigv4_headers(ctx, url, body, creds, scope_service)
    valid = _post(ctx, url, body, signed)
    assert valid == grant_refused, (
        f"the correctly signed request for a never-issued device code answered {valid!r}"
    )

    forged = dict(signed)
    auth = forged["Authorization"]
    cut = auth.rindex("Signature=") + len("Signature=")
    assert len(auth) - cut == 64, f"the SigV4 signature has {len(auth) - cut} characters, not 64"
    forged["Authorization"] = auth[:cut] + "0" * 64
    got = _post(ctx, url, body, forged)
    assert got == (403, "InvalidSignatureException", {"message": _MISMATCH}), (
        f"the request carrying a zeroed signature answered {got!r}"
    )

    again = _post(ctx, url, body, {"Content-Type": "application/json"})
    assert again == grant_refused, (
        f"the unsigned request sent after the refusal answered {again!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
