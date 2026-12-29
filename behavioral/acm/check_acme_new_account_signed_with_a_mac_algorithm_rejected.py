"""acme-new-account-signed-with-a-mac-algorithm-rejected."""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "acme-new-account-signed-with-a-mac-algorithm-rejected"
GROUP = "acme-protocol"
SERVICES = ["acm"]

_REFUSAL = (
    400,
    "urn:ietf:params:acme:error:badSignatureAlgorithm",
    "The JWS was signed with an algorithm the server does not support",
)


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


def _binding_jws(mac: bytes, key_id: str, url: str, key: _Key) -> dict:
    """The HS256 external-account-binding JWS over the account key (RFC 8555 7.3.4)."""
    prot = _b64u(json.dumps({"alg": "HS256", "kid": key_id, "url": url}).encode())
    body = _b64u(json.dumps(key.jwk).encode())
    sig = _b64u(hmac.new(mac, f"{prot}.{body}".encode(), hashlib.sha256).digest())
    return {"protected": prot, "payload": body, "signature": sig}


def _accounts(acm, endpoint_arn: str) -> set[str]:
    pages = acm.get_paginator("list_acme_accounts").paginate(AcmeEndpointArn=endpoint_arn)
    return {a["AccountUrl"] for page in pages for a in page["AcmeAccounts"]}


def _problem(raw: bytes) -> dict:
    try:
        doc = json.loads(raw)
    except ValueError:
        raise AssertionError(f"the refusal is not a JSON problem document: {raw[:300]!r}")
    assert isinstance(doc, dict), f"the refusal body is {doc!r}, not an object"
    return doc


def _post_new_account(ctx, directory: dict, key: _Key, key_id: str, mac: bytes, alg: str):
    """newAccount whose outer JWS is signed with ``alg``: ES256 by the account key, or HS256."""
    target = directory["newAccount"]
    payload = {"termsOfServiceAgreed": True,
               "externalAccountBinding": _binding_jws(mac, key_id, target, key)}
    header = {"jwk": key.jwk, "nonce": _nonce(ctx, directory), "url": target}
    if alg == "ES256":
        return _send(ctx, target, method="POST", body=_jws(key, header, payload))
    prot = _b64u(json.dumps({"alg": alg, **header}).encode())
    body = _b64u(json.dumps(payload).encode())
    sig = _b64u(hmac.new(os.urandom(32), f"{prot}.{body}".encode(), hashlib.sha256).digest())
    envelope = json.dumps({"protected": prot, "payload": body, "signature": sig}).encode()
    return _send(ctx, target, method="POST", body=envelope)


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A newAccount whose outer JWS uses the MAC algorithm HS256, which RFC 8555 6.2 forbids for
    account requests, is refused and registers nothing; the same request signed ES256 succeeds.

    Reference: https://docs.aws.amazon.com/acm/latest/userguide/acm-acme-endpoints.html
    """
    acm = ctx.client("acm")
    endpoint_arn, directory_url = _endpoint(ctx, acm)
    key_id, mac = _binding(ctx, acm, endpoint_arn)

    status, _, raw = _send(ctx, directory_url)
    assert status == 200, f"the directory answered {status}: {raw[:200]!r}"
    directory = json.loads(raw)

    key = _Key()
    status, headers, raw = _post_new_account(ctx, directory, key, key_id, mac, "HS256")
    doc = _problem(raw)
    assert (status, doc.get("type"), doc.get("detail")) == _REFUSAL, (
        f"an HS256-signed newAccount answered {status} {doc!r}, expected {_REFUSAL!r}")
    offered = doc.get("algorithms")
    assert isinstance(offered, list) and offered, (
        f"badSignatureAlgorithm must list the accepted algorithms; got {offered!r}")
    assert "ES256" in offered and "HS256" not in offered, (
        f"badSignatureAlgorithm lists {offered!r}: ES256 must be offered and the MAC algorithm not")
    assert "location" not in headers, f"the refused request returned Location {headers['location']!r}"
    left = _accounts(acm, endpoint_arn)
    assert left == set(), f"the refused registration left accounts {sorted(left)!r}"

    status, headers, raw = _post_new_account(ctx, directory, key, key_id, mac, "ES256")
    assert status == 201, f"the same newAccount signed ES256 answered {status}: {raw[:300]!r}"
    location = headers.get("location", "")
    assert re.fullmatch(_account_url_form(ctx, directory["newAccount"]), location), (
        f"newAccount Location is not an account URL under the endpoint: {location!r}")
    listed = _wait_for(lambda: _accounts(acm, endpoint_arn), lambda u: location in u,
                       budget_s=90, what="ListAcmeAccounts showing the accepted account")
    assert listed == {location}, f"the endpoint lists {sorted(listed)!r}, expected only {location!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
