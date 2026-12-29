"""assume-role-with-saml-role-attribute-with-several-pairs-serves-each-listed-role."""
from __future__ import annotations

import base64
import hashlib
import json
import re
import time
import uuid
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.x509.oid import NameOID

from behavioral_harness import tags

CHECK = "assume-role-with-saml-role-attribute-with-several-pairs-serves-each-listed-role"
GROUP = "saml-federation"
SERVICES = ["sts"]

_SAML = "urn:oasis:names:tc:SAML:2.0:assertion"
_SAMLP = "urn:oasis:names:tc:SAML:2.0:protocol"
_DS = "http://www.w3.org/2000/09/xmldsig#"
_C14N = "http://www.w3.org/2001/10/xml-exc-c14n#"
_SIGN_IN = "https://signin.aws.amazon.com/saml"
_ROLE_ATTR = "https://aws.amazon.com/SAML/Attributes/Role"
_SESSION_ATTR = "https://aws.amazon.com/SAML/Attributes/RoleSessionName"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises on every failure but the named not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _el(tag: str, attrs: dict | None = None, *children: str, ns: dict | None = None) -> str:
    """One element in exclusive-canonical form: namespaces first, then attributes, each sorted."""
    decl = "".join(f' xmlns:{p}="{u}"' for p, u in sorted((ns or {}).items()))
    rest = "".join(f' {k}="{v}"' for k, v in sorted((attrs or {}).items()))
    return f"<{tag}{decl}{rest}>{''.join(children)}</{tag}>"


def _idp(name: str):
    """A new RSA key, its self-signed certificate (base64 DER) and the IdP metadata naming both."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    cn = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name[:60])])
    start = datetime.now(timezone.utc) - timedelta(hours=2)
    cert = (
        x509.CertificateBuilder().subject_name(cn).issuer_name(cn).public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(start).not_valid_after(start + timedelta(days=3))
        .sign(key, hashes.SHA256())
    )
    cert_b64 = base64.b64encode(cert.public_bytes(serialization.Encoding.DER)).decode()
    entity = f"https://idp.example.org/{name}"
    md = "urn:oasis:names:tc:SAML:2.0:metadata"
    metadata = (
        f'<EntityDescriptor xmlns="{md}" entityID="{entity}"><IDPSSODescriptor '
        f'protocolSupportEnumeration="{_SAMLP}"><KeyDescriptor use="signing">'
        f'<KeyInfo xmlns="{_DS}"><X509Data><X509Certificate>{cert_b64}</X509Certificate>'
        "</X509Data></KeyInfo></KeyDescriptor><SingleSignOnService "
        'Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" '
        'Location="https://idp.example.org/login"/></IDPSSODescriptor></EntityDescriptor>'
    )
    return key, cert_b64, entity, metadata


def _stamp(t: datetime) -> str:
    return t.strftime("%Y-%m-%dT%H:%M:%SZ")


def _assertion(key, cert_b64: str, entity: str, role_values: list[str], session: str) -> str:
    """A base64 SAML response whose assertion carries ``role_values`` and is signed by ``key``."""
    now = datetime.now(timezone.utc)
    until = _stamp(now + timedelta(minutes=10))
    aid = f"_a{uuid.uuid4().hex}"
    issuer = _el("saml:Issuer", None, entity)
    subject = _el(
        "saml:Subject", None,
        _el("saml:NameID", {"Format": "urn:oasis:names:tc:SAML:2.0:nameid-format:transient"},
            f"u{uuid.uuid4().hex[:12]}"),
        _el("saml:SubjectConfirmation", {"Method": "urn:oasis:names:tc:SAML:2.0:cm:bearer"},
            _el("saml:SubjectConfirmationData", {"NotOnOrAfter": until, "Recipient": _SIGN_IN})),
    )
    conditions = _el(
        "saml:Conditions", {"NotBefore": _stamp(now - timedelta(minutes=2)), "NotOnOrAfter": until},
        _el("saml:AudienceRestriction", None, _el("saml:Audience", None, _SIGN_IN)),
    )
    authn = _el(
        "saml:AuthnStatement", {"AuthnInstant": _stamp(now), "SessionIndex": aid},
        _el("saml:AuthnContext", None, _el(
            "saml:AuthnContextClassRef", None,
            "urn:oasis:names:tc:SAML:2.0:ac:classes:unspecified")),
    )
    attributes = _el(
        "saml:AttributeStatement", None,
        _el("saml:Attribute", {"Name": _ROLE_ATTR},
            *(_el("saml:AttributeValue", None, v) for v in role_values)),
        _el("saml:Attribute", {"Name": _SESSION_ATTR}, _el("saml:AttributeValue", None, session)),
    )
    inner = issuer + subject + conditions + authn + attributes
    open_tag = f'<saml:Assertion xmlns:saml="{_SAML}" ID="{aid}" IssueInstant="{_stamp(now)}" Version="2.0">'
    digest = base64.b64encode(hashlib.sha256(f"{open_tag}{inner}</saml:Assertion>".encode()).digest())
    refs = _el(
        "ds:Reference", {"URI": f"#{aid}"},
        _el("ds:Transforms", None,
            _el("ds:Transform", {"Algorithm": f"{_DS}enveloped-signature"}),
            _el("ds:Transform", {"Algorithm": _C14N})),
        _el("ds:DigestMethod", {"Algorithm": "http://www.w3.org/2001/04/xmlenc#sha256"}),
        _el("ds:DigestValue", None, digest.decode()),
    )
    si_parts = (
        _el("ds:CanonicalizationMethod", {"Algorithm": _C14N}),
        _el("ds:SignatureMethod", {"Algorithm": "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"}),
        refs,
    )
    # Exclusive canonicalisation of SignedInfo alone declares the ds prefix it uses.
    signed = _el("ds:SignedInfo", None, *si_parts, ns={"ds": _DS})
    value = base64.b64encode(key.sign(signed.encode(), padding.PKCS1v15(), hashes.SHA256())).decode()
    signature = _el(
        "ds:Signature", None,
        _el("ds:SignedInfo", None, *si_parts),
        _el("ds:SignatureValue", None, value),
        _el("ds:KeyInfo", None, _el("ds:X509Data", None, _el("ds:X509Certificate", None, cert_b64))),
        ns={"ds": _DS},
    )
    response = _el(
        "samlp:Response",
        {"Destination": _SIGN_IN, "ID": f"_r{uuid.uuid4().hex}", "IssueInstant": _stamp(now), "Version": "2.0"},
        _el("saml:Issuer", None, entity, ns={"saml": _SAML}),
        _el("samlp:Status", None, _el("samlp:StatusCode", {"Value": "urn:oasis:names:tc:SAML:2.0:status:Success"})),
        f"{open_tag}{issuer}{signature}{subject}{conditions}{authn}{attributes}</saml:Assertion>",
        ns={"samlp": _SAMLP},
    )
    return base64.b64encode(response.encode()).decode()


def _refusal(call):
    """``(code, message)`` of the ClientError ``call`` raises; a success is an assertion failure."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, AssumeRoleWithSAML answered {sorted(answer)!r}")


def _first_exchange(ctx, exchange):
    """``exchange()`` retried while the new provider and role are not yet usable by STS."""
    left = ctx.time_left()
    left = 240.0 if left is None else left
    deadline = time.monotonic() + max(10.0, min(120.0, left - 60.0))
    delay = 1.0
    for _ in range(10):
        try:
            return exchange()
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code not in ("InvalidIdentityToken", "AccessDenied") or time.monotonic() >= deadline:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 16.0)
    raise AssertionError("the provider and role never became usable for AssumeRoleWithSAML")


@tags("axis:happy-path", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """One signed assertion whose Role attribute lists two role-provider pairs is exchanged for either
    listed role, each session acting as the role it named, while a third role that trusts the same
    provider but is not listed is refused.

    Reference: https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_providers_create_saml_assertions.html
    """
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    base = ctx.unique_name("sim2real-saml-pairs-")
    key, cert_b64, entity, metadata = _idp(base)
    provider_arn = iam.create_saml_provider(
        Name=base, SAMLMetadataDocument=metadata, Tags=[{"Key": "sim2real", "Value": CHECK}]
    )["SAMLProviderArn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_saml_provider(SAMLProviderArn=provider_arn), "NoSuchEntity"))
    assert provider_arn == f"arn:aws:iam::{ctx.account}:saml-provider/{base}", (
        f"provider ARN has shape {provider_arn!r}"
    )

    trust = json.dumps({"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Federated": provider_arn},
        "Action": "sts:AssumeRoleWithSAML",
        "Condition": {"StringEquals": {"SAML:aud": _SIGN_IN}},
    }]})
    roles = {}
    for label in ("first", "second", "unlisted"):
        role_name = f"{base}-{label}"
        arn = iam.create_role(
            RoleName=role_name, AssumeRolePolicyDocument=trust, Tags=[{"Key": "sim2real", "Value": CHECK}],
        )["Role"]["Arn"]
        ctx.on_cleanup(_teardown(lambda n=role_name: iam.delete_role(RoleName=n), "NoSuchEntity"))
        assert arn == f"arn:aws:iam::{ctx.account}:role/{role_name}", f"role ARN has shape {arn!r}"
        roles[label] = (role_name, arn)

    pairs = [f"{roles[label][1]},{provider_arn}" for label in ("first", "second")]
    session = "several-pairs"

    def exchange(label):
        return sts.assume_role_with_saml(
            RoleArn=roles[label][1], PrincipalArn=provider_arn,
            SAMLAssertion=_assertion(key, cert_b64, entity, pairs, session),
        )

    for label in ("second", "first"):
        got = _first_exchange(ctx, lambda lb=label: exchange(lb))
        want = f"arn:aws:sts::{ctx.account}:assumed-role/{roles[label][0]}/{session}"
        assert got["AssumedRoleUser"]["Arn"] == want, (
            f"asking for the {label} listed role assumed {got['AssumedRoleUser']['Arn']!r}, expected {want!r}"
        )
        creds = got["Credentials"]
        assert re.fullmatch(r"ASIA[A-Z0-9]{16}", creds["AccessKeyId"]), (
            f"the {label} role's key id has {len(creds['AccessKeyId'])} chars or is not ASIA-prefixed"
        )
        for field in ("SecretAccessKey", "SessionToken"):
            assert isinstance(creds[field], str) and creds[field], f"the {label} role's {field} is empty"
        who = ctx.client("sts", creds={
            "aws_access_key_id": creds["AccessKeyId"],
            "aws_secret_access_key": creds["SecretAccessKey"],
            "aws_session_token": creds["SessionToken"],
        }).get_caller_identity()
        assert who["Arn"] == want, f"the {label} role's credentials act as {who['Arn']!r}, expected {want!r}"

    code, message = _refusal(lambda: exchange("unlisted"))
    expected = ("InvalidIdentityToken", "SAML Assertion doesn't contain the requested Role and Metadata in the attributes")
    assert (code, message) == expected, (
        f"asking for a role the Role attribute does not list was refused {(code, message)!r}, expected {expected!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
