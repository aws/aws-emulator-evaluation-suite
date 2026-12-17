"""acme-new-account-with-a-revoked-external-account-binding-rejected."""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import ssl
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

from behavioral_harness import tags

CHECK = "acme-new-account-with-a-revoked-external-account-binding-rejected"
GROUP = "authorization"
SERVICES = ["acm"]

_ASSUME = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "acm-acme.amazonaws.com"},
        "Action": ["sts:AssumeRole", "sts:TagSession", "sts:SetSourceIdentity"],
        "Condition": {"StringLikeIfExists": {"sts:SourceIdentity": "acm-acme-*"}},
    }],
}
_MAY_ISSUE = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Action": "acm:RequestCertificate", "Resource": "*"}],
}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _until_not_conflicting(call) -> None:
    """Run ``call``, backing off while ACM answers ConflictException for a resource in flux."""
    pause = 1.0
    for _ in range(9):
        try:
            call()
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ConflictException":
                raise
        time.sleep(pause)
        pause = min(pause * 2, 10.0)
    call()


def _b64u(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def _unb64u(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def _stop_at(ctx, cap: float) -> float:
    left = ctx.time_left()
    return time.monotonic() + (min(left - 60, cap) if left else cap)


def _tls(verify) -> ssl.SSLContext:
    """The TLS context ``ctx.http_verify`` asks for: a CA bundle path, on, or off."""
    if isinstance(verify, str):
        return ssl.create_default_context(cafile=verify)
    context = ssl.create_default_context()
    if not verify:
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    return context


def _exchange(ctx, url: str, *, method: str = "GET", body: bytes | None = None):
    """(status, lower-cased headers, body bytes) of one request to an address the endpoint published."""
    target, route = ctx.endpoint_route(url)
    headers = dict(route)
    if body is not None:
        headers["Content-Type"] = "application/jose+json"
    request = urllib.request.Request(target, data=body, headers=headers, method=method)
    try:
        with urllib.request.urlopen(request, timeout=20, context=_tls(ctx.http_verify)) as reply:
            return reply.status, {k.lower(): v for k, v in reply.headers.items()}, reply.read()
    except urllib.error.HTTPError as err:
        return err.code, {k.lower(): v for k, v in err.headers.items()}, err.read()


class _AccountKey:
    """A P-256 ACME account key: its JWK, RFC 7638 thumbprint and ES256 signatures."""

    def __init__(self) -> None:
        self._key = ec.generate_private_key(ec.SECP256R1())
        nums = self._key.public_key().public_numbers()
        self.jwk = {
            "crv": "P-256", "kty": "EC",
            "x": _b64u(nums.x.to_bytes(32, "big")), "y": _b64u(nums.y.to_bytes(32, "big")),
        }
        canonical = json.dumps(self.jwk, sort_keys=True, separators=(",", ":")).encode()
        self.thumbprint = _b64u(hashlib.sha256(canonical).digest())

    def sign(self, data: bytes) -> str:
        r, s = decode_dss_signature(self._key.sign(data, ec.ECDSA(hashes.SHA256())))
        return _b64u(r.to_bytes(32, "big") + s.to_bytes(32, "big"))


def _register(ctx, directory: dict, key: _AccountKey, key_id: str, mac_key: bytes):
    """POST newAccount carrying an HS256 external account binding over ``key``'s JWK."""
    url = directory["newAccount"]
    _, nonce_headers, _ = _exchange(ctx, directory["newNonce"], method="HEAD")
    nonce = nonce_headers.get("replay-nonce")
    assert nonce, f"newNonce answered without a Replay-Nonce header: {sorted(nonce_headers)!r}"

    eab_protected = _b64u(json.dumps({"alg": "HS256", "kid": key_id, "url": url}).encode())
    eab_payload = _b64u(json.dumps(key.jwk).encode())
    eab_mac = hmac.new(mac_key, f"{eab_protected}.{eab_payload}".encode(), hashlib.sha256).digest()
    payload = _b64u(json.dumps({
        "termsOfServiceAgreed": True,
        "externalAccountBinding": {
            "protected": eab_protected, "payload": eab_payload, "signature": _b64u(eab_mac),
        },
    }).encode())
    protected = _b64u(json.dumps({"alg": "ES256", "jwk": key.jwk, "nonce": nonce, "url": url}).encode())
    signature = key.sign(f"{protected}.{payload}".encode())
    jws = json.dumps({"protected": protected, "payload": payload, "signature": signature}).encode()
    return _exchange(ctx, url, method="POST", body=jws)


def _accounts(acm, endpoint: str) -> dict[str, dict]:
    """PublicKeyThumbprint -> ListAcmeAccounts summary for every account of ``endpoint``."""
    found: dict[str, dict] = {}
    request: dict = {"AcmeEndpointArn": endpoint, "MaxResults": 100}
    for _ in range(50):
        page = acm.list_acme_accounts(**request)
        for account in page["AcmeAccounts"]:
            found[account["PublicKeyThumbprint"]] = account
        if not page.get("NextToken"):
            return found
        request["NextToken"] = page["NextToken"]
    raise AssertionError("ListAcmeAccounts still handed out NextToken after 50 pages")


def _binding(ctx, acm, endpoint: str, role: str) -> str:
    """A one-day binding for ``role``, retried only while the new role is invisible to ACM."""
    pause = 2.0
    for attempt in range(8):
        try:
            return acm.create_acme_external_account_binding(
                AcmeEndpointArn=endpoint, RoleArn=role, Expiration={"Value": 1, "Type": "DAYS"},
                Tags=[{"Key": "sim2real", "Value": ctx.unique_name("sim2real-acme-rvk-")}],
            )["ExternalAccountBinding"]["AcmeExternalAccountBindingArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 7:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 16.0)
    raise AssertionError("unreachable")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """An ACME newAccount whose external account binding was revoked is refused with an ACME problem
    and registers nothing, while a live binding of the same endpoint registers an account bound to it.

    Reference: https://docs.aws.amazon.com/acm/latest/userguide/acm-acme-eab.html
    """
    acm = ctx.client("acm")
    iam = ctx.client("iam")

    endpoint = acm.create_acme_endpoint(
        AuthorizationBehavior="PRE_APPROVED",
        CertificateAuthority={"PublicCertificateAuthority": {"AllowedKeyAlgorithms": ["EC_prime256v1"]}},
        Contact="NOT_REQUIRED",
        Tags=[{"Key": "sim2real", "Value": ctx.unique_name("sim2real-acme-rvk-")}],
    )["AcmeEndpointArn"]
    ctx.on_cleanup(_teardown(
        lambda: _until_not_conflicting(lambda: acm.delete_acme_endpoint(AcmeEndpointArn=endpoint)),
        "ResourceNotFoundException",
    ))
    stop = _stop_at(ctx, 300)
    while True:
        described = acm.describe_acme_endpoint(AcmeEndpointArn=endpoint)["AcmeEndpoint"]
        if described["Status"] == "ACTIVE":
            break
        if described["Status"] == "FAILED" or time.monotonic() > stop:
            raise AssertionError(f"endpoint ended {described['Status']!r}, not ACTIVE: {described.get('FailureReason')!r}")
        time.sleep(2)

    role_name = ctx.unique_name("sim2real-acme-rvk-")
    role = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(_ASSUME),
        Tags=[{"Key": "sim2real", "Value": role_name}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role_name, PolicyName="may-issue", PolicyDocument=json.dumps(_MAY_ISSUE))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="may-issue"), "NoSuchEntity"
    ))

    live = _binding(ctx, acm, endpoint, role)
    ctx.on_cleanup(_teardown(
        lambda: acm.delete_acme_external_account_binding(AcmeExternalAccountBindingArn=live),
        "ResourceNotFoundException",
    ))
    revoked = _binding(ctx, acm, endpoint, role)
    ctx.on_cleanup(_teardown(
        lambda: acm.delete_acme_external_account_binding(AcmeExternalAccountBindingArn=revoked),
        "ResourceNotFoundException",
    ))
    creds = {
        arn: acm.get_acme_external_account_binding_credentials(AcmeExternalAccountBindingArn=arn)
        for arn in (live, revoked)
    }

    acm.revoke_acme_external_account_binding(AcmeExternalAccountBindingArn=revoked)
    stop = _stop_at(ctx, 120)
    while "RevokedAt" not in acm.describe_acme_external_account_binding(
        AcmeExternalAccountBindingArn=revoked
    )["ExternalAccountBinding"]:
        if time.monotonic() > stop:
            raise AssertionError("the revoked binding never reported RevokedAt")
        time.sleep(2)

    status, _, raw = _exchange(ctx, ctx.endpoint_url(described["EndpointUrl"]))
    assert status == 200, f"the ACME directory answered HTTP {status}: {raw[:200]!r}"
    directory = {name: ctx.endpoint_url(url) for name, url in json.loads(raw).items()
                 if name in ("newAccount", "newNonce")}

    refused_key = _AccountKey()
    status, headers, raw = _register(
        ctx, directory, refused_key, creds[revoked]["KeyId"], _unb64u(creds[revoked]["MacKey"])
    )
    assert status == 403 and "location" not in headers, (
        f"newAccount with a revoked binding answered HTTP {status} (Location present="
        f"{'location' in headers}), expected a 403 refusal: {raw[:300]!r}"
    )
    assert headers.get("content-type", "").startswith("application/problem+json"), (
        f"the refusal is not an ACME problem document: content-type {headers.get('content-type')!r}"
    )
    problem = json.loads(raw)
    got = (problem.get("type"), problem.get("detail"))
    want = ("urn:ietf:params:acme:error:unauthorized", "The client lacks sufficient authorization")
    assert got == want, f"the refusal carried (type, detail) {got!r}, expected {want!r}"

    accepted_key = _AccountKey()
    status, headers, raw = _register(
        ctx, directory, accepted_key, creds[live]["KeyId"], _unb64u(creds[live]["MacKey"])
    )
    assert status == 201 and headers.get("location"), (
        f"newAccount with the live binding answered HTTP {status} (Location present="
        f"{bool(headers.get('location'))}): {raw[:300]!r}"
    )
    assert json.loads(raw).get("status") == "valid", f"the new ACME account is not valid: {raw[:300]!r}"

    stop = _stop_at(ctx, 120)
    while True:
        listed = _accounts(acm, endpoint)
        if accepted_key.thumbprint in listed:
            break
        if time.monotonic() > stop:
            raise AssertionError(f"the accepted account never listed; {len(listed)} account(s) present")
        time.sleep(2)
    mine = listed[accepted_key.thumbprint]
    assert mine["AcmeExternalAccountBindingArn"] == live, "the listed account names a binding other than the live one"
    assert mine["Status"] == "VALID", f"the accepted account lists as {mine['Status']!r}"
    assert refused_key.thumbprint not in listed, "the refused key was registered as an ACME account"
    from_revoked = [a for a in listed.values() if a.get("AcmeExternalAccountBindingArn") == revoked]
    assert not from_revoked, f"{len(from_revoked)} account(s) list the revoked binding as their origin"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
