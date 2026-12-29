"""acme-key-rollover-moves-the-account-to-the-new-key."""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "acme-key-rollover-moves-the-account-to-the-new-key"
GROUP = "acme-protocol"
SERVICES = ["acm"]

_ACME_MALFORMED = "urn:ietf:params:acme:error:malformed"


_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"


def _account_url_form(ctx, new_account_url: str) -> str:
    """The full account-URL pattern under the endpoint that publishes ``new_account_url``."""
    found = re.fullmatch(
        rf"(https://acm-acme-enroll\.{re.escape(ctx.region)}\.[a-z0-9.-]+/{_UUID})/new-account",
        new_account_url)
    assert found, f"the directory's newAccount URL has an unexpected form: {new_account_url!r}"
    return rf"{re.escape(found.group(1))}/acct/{_UUID}"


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


def _wait_for(read, done, *, budget_s: float, what: str):
    """Call ``read`` until ``done(value)``; raise naming ``what`` when the budget runs out."""
    deadline = time.monotonic() + budget_s
    seen = None
    while True:
        seen = read()
        if done(seen):
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen within {budget_s:.0f}s; last read {seen!r}")
        time.sleep(2)


def _b64u(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _unb64u(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def _send(ctx, url: str, *, method: str = "GET", body: bytes | None = None):
    """One HTTP exchange with the published ACME host -> (status, lower-cased headers, bytes)."""
    headers = {"Content-Type": "application/jose+json"} if body is not None else {}
    req = urllib.request.Request(ctx.endpoint_url(url), data=body, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            return resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read()
    except urllib.error.HTTPError as exc:
        return exc.code, {k.lower(): v for k, v in exc.headers.items()}, exc.read()


class _Key:
    """A P-256 account key generated in this process, with its public JWK and ES256 signer."""

    def __init__(self) -> None:
        from cryptography.hazmat.primitives.asymmetric import ec

        self._ec = ec
        self.private = ec.generate_private_key(ec.SECP256R1())
        pub = self.private.public_key().public_numbers()
        self.jwk = {
            "crv": "P-256",
            "kty": "EC",
            "x": _b64u(pub.x.to_bytes(32, "big")),
            "y": _b64u(pub.y.to_bytes(32, "big")),
        }

    def sign(self, signing_input: bytes) -> str:
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

        r, s = decode_dss_signature(self.private.sign(signing_input, self._ec.ECDSA(hashes.SHA256())))
        return _b64u(r.to_bytes(32, "big") + s.to_bytes(32, "big"))


def _jws(key: _Key, header: dict, payload) -> bytes:
    """A flattened ES256 JWS; ``payload`` None means the empty POST-as-GET payload."""
    prot = _b64u(json.dumps({"alg": "ES256", **header}).encode())
    body = "" if payload is None else _b64u(json.dumps(payload).encode())
    sig = key.sign(f"{prot}.{body}".encode())
    return json.dumps({"protected": prot, "payload": body, "signature": sig}).encode()


def _nonce(ctx, directory: dict) -> str:
    _, headers, _ = _send(ctx, directory["newNonce"], method="HEAD")
    nonce = headers.get("replay-nonce", "")
    assert nonce, f"newNonce answered no Replay-Nonce header; headers {sorted(headers)!r}"
    return nonce


def _register(ctx, directory: dict, key: _Key, key_id: str, mac: bytes) -> str:
    """newAccount bound to the external account; returns the account URL from Location."""
    url = directory["newAccount"]
    inner_prot = _b64u(json.dumps({"alg": "HS256", "kid": key_id, "url": url}).encode())
    inner_body = _b64u(json.dumps(key.jwk).encode())
    inner_sig = _b64u(hmac.new(mac, f"{inner_prot}.{inner_body}".encode(), hashlib.sha256).digest())
    payload = {
        "termsOfServiceAgreed": True,
        "externalAccountBinding": {
            "protected": inner_prot, "payload": inner_body, "signature": inner_sig,
        },
    }
    status, headers, raw = _send(
        ctx, url, method="POST",
        body=_jws(key, {"jwk": key.jwk, "nonce": _nonce(ctx, directory), "url": url}, payload),
    )
    assert status == 201, f"newAccount with a valid binding answered {status}: {raw[:300]!r}"
    location = headers.get("location", "")
    assert re.fullmatch(_account_url_form(ctx, url), location), (
        f"newAccount Location is not an account URL under the endpoint: {location!r}")
    return location


def _account_post(ctx, directory: dict, key: _Key, account_url: str, payload):
    """A kid-signed POST to the account URL -> (status, parsed body)."""
    status, _, raw = _send(
        ctx, account_url, method="POST",
        body=_jws(key, {"kid": account_url, "nonce": _nonce(ctx, directory), "url": account_url},
                  payload),
    )
    try:
        doc = json.loads(raw)
    except ValueError:
        raise AssertionError(f"the account URL answered {status} with a non-JSON body {raw[:300]!r}")
    return status, doc


def _endpoint(ctx, acm) -> tuple[str, str]:
    arn = acm.create_acme_endpoint(
        AuthorizationBehavior="PRE_APPROVED",
        Contact="NOT_REQUIRED",
        CertificateAuthority={"PublicCertificateAuthority": {"AllowedKeyAlgorithms": ["EC_secp384r1"]}},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["AcmeEndpointArn"]
    ctx.on_cleanup(_teardown(lambda a=arn: acm.delete_acme_endpoint(AcmeEndpointArn=a),
                             "ResourceNotFoundException"))
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:acm:{re.escape(ctx.region)}:{ctx.account}:acme-endpoint/[a-zA-Z0-9-]+", arn
    ), f"CreateAcmeEndpoint returned an ARN of unexpected form: {arn!r}"

    def state():
        ep = acm.describe_acme_endpoint(AcmeEndpointArn=arn)["AcmeEndpoint"]
        assert ep["Status"] != "FAILED", f"the endpoint failed: {ep.get('FailureReason')!r}"
        return ep

    ep = _wait_for(state, lambda e: e["Status"] == "ACTIVE", budget_s=300, what="endpoint ACTIVE")
    url = ep["EndpointUrl"]
    assert re.fullmatch(
        rf"https://acm-acme-enroll\.{re.escape(ctx.region)}\.[a-z0-9.-]+/{_UUID}/directory", url
    ), f"EndpointUrl is not the endpoint's ACME directory URL: {url!r}"
    return arn, url


def _binding(ctx, acm, endpoint_arn: str) -> tuple[str, bytes]:
    """A role ACME may assume, and an external account binding on it -> (key id, MAC key)."""
    iam = ctx.client("iam")
    role = ctx.unique_name("sim2real-acme-holder-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "acm-acme.amazonaws.com"},
        "Action": ["sts:AssumeRole", "sts:TagSession", "sts:SetSourceIdentity"]}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda r=role: iam.delete_role(RoleName=r), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="issue", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": ["acm:RequestCertificate"], "Resource": "*"}]}))
    ctx.on_cleanup(_teardown(lambda r=role: iam.delete_role_policy(RoleName=r, PolicyName="issue"),
                             "NoSuchEntity"))
    for attempt in range(10):  # a new role is refused until IAM propagates it to ACM
        try:
            eab = acm.create_acme_external_account_binding(
                AcmeEndpointArn=endpoint_arn, RoleArn=role_arn)["ExternalAccountBinding"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    eab_arn = eab["AcmeExternalAccountBindingArn"]
    ctx.on_cleanup(_teardown(
        lambda a=eab_arn: acm.delete_acme_external_account_binding(AcmeExternalAccountBindingArn=a),
        "ResourceNotFoundException"))
    creds = acm.get_acme_external_account_binding_credentials(AcmeExternalAccountBindingArn=eab_arn)
    assert re.fullmatch(_UUID, creds["KeyId"]), "the binding's KeyId is not a lower-case UUID"
    assert re.fullmatch(r"[A-Za-z0-9_-]{43}", creds["MacKey"]), (
        "the binding's MacKey is not 43 characters of unpadded base64url")
    mac = _unb64u(creds["MacKey"])
    assert len(mac) == 32, f"the binding's MacKey decodes to {len(mac)} bytes, expected 32"
    return creds["KeyId"], mac


def _thumbprint(jwk: dict) -> str:
    """The RFC 7638 SHA-256 thumbprint of an EC public JWK, base64url without padding."""
    canonical = json.dumps({k: jwk[k] for k in ("crv", "kty", "x", "y")},
                           separators=(",", ":"), sort_keys=True).encode()
    return _b64u(hashlib.sha256(canonical).digest())


def _roll_over(ctx, directory: dict, old: _Key, new: _Key, account_url: str):
    """keyChange (RFC 8555 7.3.5): an outer JWS by the old key wrapping one by the new key."""
    url = directory["keyChange"]
    inner = json.loads(_jws(new, {"jwk": new.jwk, "url": url},
                            {"account": account_url, "oldKey": old.jwk}))
    status, _, raw = _send(
        ctx, url, method="POST",
        body=_jws(old, {"kid": account_url, "nonce": _nonce(ctx, directory), "url": url}, inner),
    )
    return status, raw


def _thumbprint_of(acm, endpoint_arn: str, account_url: str) -> str:
    """The account's PublicKeyThumbprint; "" while the new account is not yet readable."""
    try:
        return acm.describe_acme_account(AcmeEndpointArn=endpoint_arn, AccountUrl=account_url)[
            "AcmeAccount"]["PublicKeyThumbprint"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return ""
        raise


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """An ACME key rollover (RFC 8555 7.3.5) keeps the account URL, moves PublicKeyThumbprint
    to the new key's RFC 7638 thumbprint, and leaves only the new key able to sign for it.

    Reference: https://docs.aws.amazon.com/acm/latest/userguide/acm-acme-eab.html
    """
    acm = ctx.client("acm")
    endpoint_arn, directory_url = _endpoint(ctx, acm)
    key_id, mac = _binding(ctx, acm, endpoint_arn)

    status, _, raw = _send(ctx, directory_url)
    assert status == 200, f"the directory answered {status}: {raw[:200]!r}"
    directory = json.loads(raw)

    old, new = _Key(), _Key()
    account_url = _register(ctx, directory, old, key_id, mac)
    first = _wait_for(lambda: _thumbprint_of(acm, endpoint_arn, account_url),
                      lambda t: bool(t), budget_s=90, what="the account becoming describable")
    assert first == _thumbprint(old.jwk), (
        f"PublicKeyThumbprint is {first!r}; the registered key's RFC 7638 thumbprint is "
        f"{_thumbprint(old.jwk)!r}")

    code, raw = _roll_over(ctx, directory, old, new, account_url)
    assert code == 200, f"keyChange answered {code}: {raw[:300]!r}"

    moved = _wait_for(lambda: _thumbprint_of(acm, endpoint_arn, account_url),
                      lambda t: t != first, budget_s=90,
                      what="PublicKeyThumbprint changing after the rollover")
    assert moved == _thumbprint(new.jwk), (
        f"after the rollover PublicKeyThumbprint is {moved!r}; the new key's thumbprint is "
        f"{_thumbprint(new.jwk)!r}")

    code, doc = _account_post(ctx, directory, new, account_url, {})
    assert (code, doc.get("status")) == (200, "valid"), (
        f"the new key signing for the account answered {code} {doc!r}, expected 200 valid")

    code, doc = _account_post(ctx, directory, old, account_url, {})
    assert (code, doc.get("type"), doc.get("detail")) == (
        400, _ACME_MALFORMED, "JWS signature verification failed"), (
        f"the retired key signing for the account answered {code} {doc!r}")

    def listed() -> set[str]:
        pages = acm.get_paginator("list_acme_accounts").paginate(AcmeEndpointArn=endpoint_arn)
        return {a["AccountUrl"] for page in pages for a in page["AcmeAccounts"]}

    urls = _wait_for(listed, lambda u: account_url in u, budget_s=90,
                     what="ListAcmeAccounts showing the account")
    assert urls == {account_url}, (
        f"the endpoint lists accounts {sorted(urls)!r}; the rollover must keep the one account URL")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
