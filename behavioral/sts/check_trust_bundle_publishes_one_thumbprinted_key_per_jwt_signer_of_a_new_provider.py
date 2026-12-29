"""trust-bundle-publishes-one-thumbprinted-key-per-jwt-signer-of-a-new-provider."""
from __future__ import annotations

import base64
import hashlib
import json
import re
import time

from botocore.exceptions import ClientError
from cryptography.hazmat.primitives.asymmetric import ec, rsa

from behavioral_harness import tags

CHECK = "trust-bundle-publishes-one-thumbprinted-key-per-jwt-signer-of-a-new-provider"
GROUP = "workload-identity"
SERVICES = ["sts"]

# The JWK each signer key algorithm is published as: (kty, curve or modulus bits).
_JWK_FORM = {
    "RSA_2048": ("RSA", 2048),
    "RSA_3072": ("RSA", 3072),
    "RSA_4096": ("RSA", 4096),
    "ECC_NIST_P256": ("EC", "P-256"),
    "ECC_NIST_P384": ("EC", "P-384"),
    "ECC_NIST_P521": ("EC", "P-521"),
}
_CURVES = {"P-256": ec.SECP256R1(), "P-384": ec.SECP384R1(), "P-521": ec.SECP521R1()}


def _b64int(text: str) -> int:
    return int.from_bytes(base64.urlsafe_b64decode(text + "=" * (-len(text) % 4)), "big")


def _thumbprint(jwk: dict) -> str:
    """The RFC 7638 SHA-256 thumbprint of a public JWK: its required members, sorted, compact."""
    if jwk["kty"] == "RSA":
        members = {"e": jwk["e"], "kty": "RSA", "n": jwk["n"]}
    else:
        members = {"crv": jwk["crv"], "kty": "EC", "x": jwk["x"], "y": jwk["y"]}
    digest = hashlib.sha256(json.dumps(members, separators=(",", ":"), sort_keys=True).encode())
    return base64.urlsafe_b64encode(digest.digest()).rstrip(b"=").decode()


def _drop_provider(iam, arn: str) -> None:
    """Delete the provider and wait until its deletion task reports SUCCEEDED."""
    try:
        task = iam.delete_workload_identity_provider(WorkloadIdentityProviderArn=arn)["DeletionTaskId"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchEntity":
            return
        raise
    deadline = time.monotonic() + 45
    while True:
        status = iam.get_workload_identity_provider_deletion_status(DeletionTaskId=task)["Status"]
        if status == "SUCCEEDED":
            return
        if status == "FAILED" or time.monotonic() > deadline:
            raise AssertionError(f"provider deletion ended {status!r}")
        time.sleep(2)


def _signers(iam, arn: str) -> list:
    """Every outbound signer IAM lists for the provider, retried while the new provider is not found."""
    pause = 1.0
    for attempt in range(8):
        try:
            pages = iam.get_paginator("list_workload_identity_provider_outbound_signers").paginate(
                WorkloadIdentityProviderArn=arn
            )
            return [s for page in pages for s in page["OutboundSigners"]]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity" or attempt == 7:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 8.0)
    raise AssertionError("unreachable")


def _bundles_once_served(ctx, sts, arn: str) -> list:
    """GetTrustBundles once the new provider reaches STS; it answers not-found until then."""
    left = ctx.time_left()
    left = 300.0 if left is None else left
    deadline = time.monotonic() + max(10.0, min(180.0, left - 60))
    pause = 1.0
    while True:
        try:
            return sts.get_trust_bundles(ProviderArn=arn)["TrustBundles"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
            if time.monotonic() > deadline:
                raise AssertionError("the new provider's trust bundles were never served")
        time.sleep(pause)
        pause = min(pause * 2, 2.0)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A new provider's trust bundle, keyed by its trust domain, publishes one valid public JWK per
    JWT signer IAM lists, of that signer's key type, with kid set to the key's RFC 7638 thumbprint.

    Reference: https://docs.aws.amazon.com/STS/latest/APIReference/API_GetTrustBundles.html
    """
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    name = ctx.unique_name("sim2real-tb-keys-")
    domain = f"{name.lower()}.example.org"

    created = iam.create_workload_identity_provider(
        ProviderName=name, Scheme="SPIFFE", WorkloadIdentityDomain=domain,
        ResourceScope="ACCOUNT", Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    arn = created["Arn"]
    ctx.on_cleanup(lambda a=arn: _drop_provider(iam, a))
    assert re.fullmatch(rf"arn:[^:]+:iam::{ctx.account}:workload-identity-provider/{re.escape(name)}", arn), (
        f"provider ARN of {len(arn)} chars does not name the provider"
    )

    signers = _signers(iam, arn)
    jwt_algs = sorted(s["Configuration"]["Jwt"]["KeyAlgorithm"] for s in signers if s["SignerType"] == "JWT")
    assert jwt_algs, f"a new provider lists no JWT signer: {signers!r}"
    unknown = [a for a in jwt_algs if a not in _JWK_FORM]
    assert not unknown, f"JWT signer key algorithms with no known JWK form: {unknown!r}"

    bundles = _bundles_once_served(ctx, sts, arn)
    assert [b["TrustDomain"] for b in bundles] == [domain], (
        f"trust domains {[b['TrustDomain'] for b in bundles]!r}, expected only {domain!r}"
    )
    doc = json.loads(bundles[0]["Bundle"])
    hint = doc.get("spiffe_refresh_hint")
    assert isinstance(hint, int) and hint > 0, f"spiffe_refresh_hint is {hint!r}"
    keys = doc.get("keys")
    assert isinstance(keys, list) and len(keys) == len(jwt_algs), (
        f"{len(keys) if isinstance(keys, list) else keys!r} keys for {len(jwt_algs)} JWT signers"
    )

    forms = []
    for key in keys:
        assert key.get("use") == "jwt-svid", f"key use {key.get('use')!r}, expected 'jwt-svid'"
        assert "d" not in key, "a published JWK carries a private member"
        assert key.get("kid") == _thumbprint(key), (
            f"kid {key.get('kid')!r} is not the key's thumbprint {_thumbprint(key)!r}"
        )
        if key["kty"] == "RSA":
            public = rsa.RSAPublicNumbers(_b64int(key["e"]), _b64int(key["n"])).public_key()
            forms.append(("RSA", public.key_size))
        else:
            assert key["kty"] == "EC" and key.get("crv") in _CURVES, f"key type {key['kty']!r} {key.get('crv')!r}"
            # Building the key checks that the point lies on the named curve.
            ec.EllipticCurvePublicNumbers(_b64int(key["x"]), _b64int(key["y"]), _CURVES[key["crv"]]).public_key()
            forms.append(("EC", key["crv"]))
    expected = sorted((_JWK_FORM[a] for a in jwt_algs), key=repr)
    assert sorted(forms, key=repr) == expected, f"published key forms {forms!r}, expected {expected!r}"
    kids = [k["kid"] for k in keys]
    assert len(set(kids)) == len(kids), f"duplicate kid values among {len(kids)} keys"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
