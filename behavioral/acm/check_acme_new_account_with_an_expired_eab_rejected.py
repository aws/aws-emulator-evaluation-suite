"""acme-new-account-with-an-expired-eab-rejected."""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from urllib.parse import urlsplit

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "acme-new-account-with-an-expired-eab-rejected"
GROUP = "overly-permissive"
SERVICES = ["acm"]

_ISSUER_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "acm-acme.amazonaws.com"},
        "Action": ["sts:AssumeRole", "sts:TagSession", "sts:SetSourceIdentity"],
    }],
}
_ISSUER_GRANT = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Action": "acm:RequestCertificate", "Resource": "*"}],
}
_UNIT_SECONDS = {"MINUTES": 60, "HOURS": 3600, "DAYS": 86400}
_UUID = r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where any failure but the named not-found codes raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_for(read, done, budget_s: float, what: str):
    """Return read() once done(value) holds; raise naming ``what`` when the budget ends."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not observed within {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _cap(ctx, wanted: float) -> float:
    left = ctx.time_left()
    return wanted if left is None else max(5.0, min(wanted, left - 60.0))


def _endpoint_gone(ctx, acm, arn: str) -> None:
    """Delete the endpoint and wait, within the cleanup budget, until a read no longer finds it."""
    acm.delete_acme_endpoint(AcmeEndpointArn=arn)
    left = ctx.time_left()
    budget = 40.0 if left is None else max(5.0, min(40.0, left - 10.0))
    deadline = time.monotonic() + budget
    while True:
        try:
            acm.describe_acme_endpoint(AcmeEndpointArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"ACME endpoint still describable {budget:.0f}s after its delete")
        time.sleep(2)


def _issuer_role(ctx, iam) -> str:
    name = ctx.unique_name("sim2real-behav-eabttl-")
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(_ISSUER_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:aws[a-z-]*:iam::{ctx.account}:role/{re.escape(name)}", arn), (
        f"CreateRole returned a role ARN outside the IAM role form: {arn!r}"
    )
    iam.put_role_policy(RoleName=name, PolicyName="issue", PolicyDocument=json.dumps(_ISSUER_GRANT))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="issue"), "NoSuchEntity"))
    return arn


def _binding(ctx, acm, endpoint_arn: str, role_arn: str, value: int, unit: str) -> dict:
    """A binding expiring ``value`` ``unit`` after creation, retried only while the role propagates."""
    for attempt in range(10):
        try:
            made = acm.create_acme_external_account_binding(
                AcmeEndpointArn=endpoint_arn, RoleArn=role_arn,
                Expiration={"Value": value, "Type": unit},
                Tags=[{"Key": "sim2real", "Value": CHECK}],
            )["ExternalAccountBinding"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    arn = made["AcmeExternalAccountBindingArn"]
    ctx.on_cleanup(_teardown(
        lambda a=arn: acm.delete_acme_external_account_binding(AcmeExternalAccountBindingArn=a),
        "ResourceNotFoundException"))
    prefix = f"{endpoint_arn}/acme-external-account-binding/"
    assert arn.startswith(prefix) and len(arn) > len(prefix), (
        f"binding ARN is not under its endpoint: {arn!r}"
    )
    return acm.describe_acme_external_account_binding(
        AcmeExternalAccountBindingArn=arn)["ExternalAccountBinding"]


def _b64u(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def _unb64u(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def _fetch(ctx, url: str, method: str = "GET", body: bytes | None = None):
    """(status, lower-case headers, body bytes) of one request to a host the endpoint published."""
    target, route = ctx.endpoint_route(url)
    headers = dict(route)
    if body is not None:
        headers["Content-Type"] = "application/jose+json"
    req = urllib.request.Request(target, data=body, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            return resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read()
    except urllib.error.HTTPError as err:
        return err.code, {k.lower(): v for k, v in err.headers.items()}, err.read()


class _Registrar:
    """Registers ACME accounts (RFC 8555 7.3) with external account binding (7.3.4)."""

    def __init__(self, ctx, directory_url: str):
        from cryptography.hazmat.primitives.asymmetric import ec

        self.ctx = ctx
        status, _, raw = _fetch(ctx, directory_url)
        assert status == 200, f"the ACME directory answered HTTP {status}: {raw[:200]!r}"
        directory = json.loads(raw)
        self.new_account = directory["newAccount"]
        self.new_nonce = directory["newNonce"]
        self.ec = ec

    def _nonce(self) -> str:
        _, headers, _ = _fetch(self.ctx, self.new_nonce, method="HEAD")
        assert headers.get("replay-nonce"), f"newNonce gave no Replay-Nonce: {sorted(headers)}"
        return headers["replay-nonce"]

    def register(self, key_id: str, mac_key: bytes):
        """(status, headers, body) of a newAccount bound to ``key_id`` with a fresh P-256 key."""
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

        key = self.ec.generate_private_key(self.ec.SECP256R1())
        pub = key.public_key().public_numbers()
        jwk = {"crv": "P-256", "kty": "EC",
               "x": _b64u(pub.x.to_bytes(32, "big")), "y": _b64u(pub.y.to_bytes(32, "big"))}
        inner_head = _b64u(json.dumps({"alg": "HS256", "kid": key_id,
                                       "url": self.new_account}).encode())
        inner_body = _b64u(json.dumps(jwk).encode())
        inner_sig = hmac.new(mac_key, f"{inner_head}.{inner_body}".encode(), hashlib.sha256)
        payload = _b64u(json.dumps({
            "termsOfServiceAgreed": True,
            "externalAccountBinding": {"protected": inner_head, "payload": inner_body,
                                       "signature": _b64u(inner_sig.digest())},
        }).encode())
        head = _b64u(json.dumps({"alg": "ES256", "jwk": jwk, "nonce": self._nonce(),
                                 "url": self.new_account}).encode())
        r, s = decode_dss_signature(
            key.sign(f"{head}.{payload}".encode(), self.ec.ECDSA(hashes.SHA256())))
        jws = {"protected": head, "payload": payload,
               "signature": _b64u(r.to_bytes(32, "big") + s.to_bytes(32, "big"))}
        return _fetch(self.ctx, self.new_account, "POST", json.dumps(jws).encode())


def _account_urls(acm, endpoint_arn: str) -> set:
    urls, kwargs = set(), {"AcmeEndpointArn": endpoint_arn}
    while True:
        page = acm.list_acme_accounts(**kwargs)
        urls |= {a["AccountUrl"] for a in page["AcmeAccounts"]}
        if not page.get("NextToken"):
            return urls
        kwargs["NextToken"] = page["NextToken"]


# timing:real-time — ttl: 60 s https://docs.aws.amazon.com/acm/latest/userguide/acm-acme-eab.html
@tags("axis:rejection", "cap:c4", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data", "timing:real-time")
def run(ctx) -> None:
    """A one-minute binding registers before its ExpiresAt and reads as used; once ExpiresAt passes
    unused a newAccount is refused as unauthorized, nothing registers and it stays unused, while a
    one-day binding registers; each ExpiresAt is CreatedAt plus the requested lifetime.

    Reference: https://docs.aws.amazon.com/acm/latest/userguide/acm-acme-eab.html
    """
    acm = ctx.client("acm")
    iam = ctx.client("iam")

    role_arn = _issuer_role(ctx, iam)
    endpoint_arn = acm.create_acme_endpoint(
        AuthorizationBehavior="PRE_APPROVED", Contact="NOT_REQUIRED",
        CertificateAuthority={"PublicCertificateAuthority": {"AllowedKeyAlgorithms": ["EC_prime256v1"]}},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["AcmeEndpointArn"]
    ctx.on_cleanup(_teardown(lambda: _endpoint_gone(ctx, acm, endpoint_arn), "ResourceNotFoundException"))
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:acm:{re.escape(ctx.region)}:{ctx.account}:acme-endpoint/[a-zA-Z0-9-]+",
        endpoint_arn), f"CreateAcmeEndpoint returned an ARN outside the endpoint form: {endpoint_arn!r}"
    endpoint = _wait_for(
        lambda: acm.describe_acme_endpoint(AcmeEndpointArn=endpoint_arn)["AcmeEndpoint"],
        lambda e: e["Status"] in ("ACTIVE", "FAILED"), _cap(ctx, 240), "endpoint ACTIVE")
    assert endpoint["Status"] == "ACTIVE", f"endpoint settled as {endpoint['Status']!r}"
    assert re.fullmatch(r"https://[A-Za-z0-9.-]+(:[0-9]+)?(/\S*)?", endpoint.get("EndpointUrl", "")), (
        f"the ACTIVE endpoint publishes no https EndpointUrl: {endpoint.get('EndpointUrl')!r}"
    )

    prompt = _binding(ctx, acm, endpoint_arn, role_arn, 1, "MINUTES")
    short = _binding(ctx, acm, endpoint_arn, role_arn, 1, "MINUTES")
    lasting = _binding(ctx, acm, endpoint_arn, role_arn, 1, "DAYS")
    for unit, made in (("MINUTES", prompt), ("MINUTES", short), ("DAYS", lasting)):
        lifetime = (made["ExpiresAt"] - made["CreatedAt"]).total_seconds()
        assert abs(lifetime - _UNIT_SECONDS[unit]) <= 5, (
            f"a binding of 1 {unit} expires {lifetime!r} s after its CreatedAt"
        )

    creds = {}
    for name, made in (("prompt", prompt), ("short", short), ("lasting", lasting)):
        got = acm.get_acme_external_account_binding_credentials(
            AcmeExternalAccountBindingArn=made["AcmeExternalAccountBindingArn"])
        key_id, mac_text = got.get("KeyId"), got.get("MacKey")
        assert isinstance(key_id, str) and re.fullmatch(_UUID, key_id), (
            f"{name} binding's KeyId is not a UUID: {key_id!r}"
        )
        assert isinstance(mac_text, str) and re.fullmatch(r"[A-Za-z0-9_-]+={0,2}", mac_text), (
            f"{name} binding's MacKey is not base64url text ({type(mac_text).__name__})"
        )
        mac_key = _unb64u(mac_text.rstrip("="))
        # HS256 needs a key at least as long as the SHA-256 output (RFC 7518 section 3.2).
        assert len(mac_key) >= 32, f"{name} binding's MacKey decodes to {len(mac_key)} bytes"
        creds[name] = (key_id, mac_key)
    assert len({kid for kid, _ in creds.values()}) == 3, "three bindings share a KeyId"

    endpoint_host = urlsplit(endpoint["EndpointUrl"]).netloc

    def account_url(headers: dict) -> str:
        url = headers.get("location", "")
        parts = urlsplit(url)
        assert parts.scheme == "https" and parts.netloc == endpoint_host, (
            f"the created account's Location {url!r} is not an https URL on {endpoint_host!r}"
        )
        return url

    registrar = _Registrar(ctx, ctx.endpoint_url(endpoint["EndpointUrl"]))
    sent_at = time.time()
    prompt_expires = prompt["ExpiresAt"].astimezone(timezone.utc).timestamp()
    assert sent_at < prompt_expires, (
        f"the one-minute binding expired {sent_at - prompt_expires:.0f} s before its registration was sent"
    )
    status, headers, raw = registrar.register(*creds["prompt"])
    assert status == 201, f"newAccount with an unexpired one-minute binding answered {status}: {raw[:300]!r}"
    prompt_url = account_url(headers)
    used = _wait_for(
        lambda: acm.describe_acme_external_account_binding(
            AcmeExternalAccountBindingArn=prompt["AcmeExternalAccountBindingArn"])["ExternalAccountBinding"],
        lambda b: "LastUsedAt" in b, _cap(ctx, 60), "LastUsedAt on the binding that registered")
    assert isinstance(used["LastUsedAt"], datetime), (
        f"the used binding's LastUsedAt is not a timestamp: {used['LastUsedAt']!r}"
    )

    expires = short["ExpiresAt"].astimezone(timezone.utc).timestamp()
    # Hold until the short binding's lifetime has run out by this host's clock, with a margin
    # for skew between it and the service's clock.
    _wait_for(time.time, lambda now: now > expires + 15, _cap(ctx, 150), "the binding's expiry")

    status, headers, raw = registrar.register(*creds["lasting"])
    assert status == 201, f"newAccount with the one-day binding answered {status}: {raw[:300]!r}"
    control_url = account_url(headers)

    status, headers, raw = registrar.register(*creds["short"])
    assert status == 403, (
        f"newAccount with the expired binding answered HTTP {status} "
        f"(Location {headers.get('location')!r}): {raw[:300]!r}"
    )
    problem = json.loads(raw)
    assert (problem.get("type"), problem.get("detail")) == (
        "urn:ietf:params:acme:error:unauthorized", "The client lacks sufficient authorization"), (
        f"the expired-binding refusal reads {problem!r}"
    )

    registered = {prompt_url, control_url}
    listed = _wait_for(lambda: _account_urls(acm, endpoint_arn), lambda u: registered <= u,
                       _cap(ctx, 60), "both registered accounts in ListAcmeAccounts")
    assert listed == registered, (
        f"the endpoint holds {len(listed)} accounts; only the two accepted registrations should exist"
    )
    after = acm.describe_acme_external_account_binding(
        AcmeExternalAccountBindingArn=short["AcmeExternalAccountBindingArn"])["ExternalAccountBinding"]
    assert "LastUsedAt" not in after, f"the expired binding reads as used: {after.get('LastUsedAt')!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
