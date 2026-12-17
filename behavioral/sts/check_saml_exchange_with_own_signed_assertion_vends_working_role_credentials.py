"""saml-exchange-with-own-signed-assertion-vends-working-role-credentials."""
from __future__ import annotations

import base64
import hashlib
import json
import re
import time
import uuid
from datetime import datetime, timedelta, timezone

from botocore import UNSIGNED
from botocore.config import Config
from botocore.exceptions import ClientError
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.x509.oid import NameOID

from behavioral_harness import tags

CHECK = "saml-exchange-with-own-signed-assertion-vends-working-role-credentials"
GROUP = "assume-role-with-saml"
SERVICES = ["sts"]

_AUDIENCE = "https://signin.aws.amazon.com/saml"
_NS_ASSERTION = "urn:oasis:names:tc:SAML:2.0:assertion"
_NS_PROTOCOL = "urn:oasis:names:tc:SAML:2.0:protocol"
_NS_DSIG = "http://www.w3.org/2000/09/xmldsig#"
_EXC_C14N = "http://www.w3.org/2001/10/xml-exc-c14n#"
_PERSISTENT = "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises, except on ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _signing_pair(entity_id: str):
    """A fresh RSA key and a self-signed certificate naming the identity provider."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, entity_id[8:60])])
    now = datetime.now(timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=2))
        .sign(key, hashes.SHA256())
    )
    der = cert.public_bytes(serialization.Encoding.DER)
    return key, base64.b64encode(der).decode()


def _metadata(entity_id: str, cert_b64: str) -> str:
    return (
        f'<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="{entity_id}">'
        f'<md:IDPSSODescriptor protocolSupportEnumeration="{_NS_PROTOCOL}">'
        f'<md:KeyDescriptor use="signing"><ds:KeyInfo xmlns:ds="{_NS_DSIG}"><ds:X509Data>'
        f"<ds:X509Certificate>{cert_b64}</ds:X509Certificate></ds:X509Data></ds:KeyInfo>"
        "</md:KeyDescriptor>"
        '<md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" '
        'Location="https://idp.example.com/sso"/>'
        "</md:IDPSSODescriptor></md:EntityDescriptor>"
    )


def _ts(moment: datetime) -> str:
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


def _response(key, cert_b64: str, *, entity_id: str, subject: str, role_attr: str, session: str) -> str:
    """A base64 SAML Response holding one assertion with an enveloped RSA-SHA256 signature.

    Every element is written already in exclusive-canonical form (no whitespace, explicit end
    tags, attributes sorted), so the canonical bytes are the bytes written here.
    """
    now = datetime.now(timezone.utc)
    later = _ts(now + timedelta(minutes=5))
    aid = "_" + uuid.uuid4().hex
    head = f'<saml2:Assertion xmlns:saml2="{_NS_ASSERTION}" ID="{aid}" IssueInstant="{_ts(now)}" Version="2.0">'
    issuer = f"<saml2:Issuer>{entity_id}</saml2:Issuer>"
    body = (
        f'<saml2:Subject><saml2:NameID Format="{_PERSISTENT}">{subject}</saml2:NameID>'
        '<saml2:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer">'
        f'<saml2:SubjectConfirmationData NotOnOrAfter="{later}" Recipient="{_AUDIENCE}">'
        "</saml2:SubjectConfirmationData></saml2:SubjectConfirmation></saml2:Subject>"
        f'<saml2:Conditions NotBefore="{_ts(now - timedelta(minutes=1))}" NotOnOrAfter="{later}">'
        f"<saml2:AudienceRestriction><saml2:Audience>{_AUDIENCE}</saml2:Audience>"
        "</saml2:AudienceRestriction></saml2:Conditions>"
        f'<saml2:AuthnStatement AuthnInstant="{_ts(now)}" SessionIndex="{aid}s">'
        "<saml2:AuthnContext><saml2:AuthnContextClassRef>"
        "urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport"
        "</saml2:AuthnContextClassRef></saml2:AuthnContext></saml2:AuthnStatement>"
        "<saml2:AttributeStatement>"
        '<saml2:Attribute Name="https://aws.amazon.com/SAML/Attributes/Role">'
        f"<saml2:AttributeValue>{role_attr}</saml2:AttributeValue></saml2:Attribute>"
        '<saml2:Attribute Name="https://aws.amazon.com/SAML/Attributes/RoleSessionName">'
        f"<saml2:AttributeValue>{session}</saml2:AttributeValue></saml2:Attribute>"
        "</saml2:AttributeStatement></saml2:Assertion>"
    )
    digest = base64.b64encode(hashlib.sha256((head + issuer + body).encode()).digest()).decode()
    signed_info = (
        f'<ds:SignedInfo><ds:CanonicalizationMethod Algorithm="{_EXC_C14N}"></ds:CanonicalizationMethod>'
        '<ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256">'
        f'</ds:SignatureMethod><ds:Reference URI="#{aid}"><ds:Transforms>'
        f'<ds:Transform Algorithm="{_NS_DSIG}enveloped-signature"></ds:Transform>'
        f'<ds:Transform Algorithm="{_EXC_C14N}"></ds:Transform></ds:Transforms>'
        '<ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"></ds:DigestMethod>'
        f"<ds:DigestValue>{digest}</ds:DigestValue></ds:Reference></ds:SignedInfo>"
    )
    # Canonicalised alone, SignedInfo carries the ds namespace it inherits from Signature.
    canonical_si = signed_info.replace("<ds:SignedInfo>", f'<ds:SignedInfo xmlns:ds="{_NS_DSIG}">', 1)
    sig_value = base64.b64encode(
        key.sign(canonical_si.encode(), padding.PKCS1v15(), hashes.SHA256())
    ).decode()
    signature = (
        f'<ds:Signature xmlns:ds="{_NS_DSIG}">{signed_info}'
        f"<ds:SignatureValue>{sig_value}</ds:SignatureValue><ds:KeyInfo><ds:X509Data>"
        f"<ds:X509Certificate>{cert_b64}</ds:X509Certificate></ds:X509Data></ds:KeyInfo></ds:Signature>"
    )
    response = (
        f'<samlp:Response xmlns:samlp="{_NS_PROTOCOL}" Destination="{_AUDIENCE}" '
        f'ID="_{uuid.uuid4().hex}" IssueInstant="{_ts(now)}" Version="2.0">'
        f'<saml2:Issuer xmlns:saml2="{_NS_ASSERTION}">{entity_id}</saml2:Issuer>'
        '<samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success">'
        "</samlp:StatusCode></samlp:Status>"
        f"{head}{issuer}{signature}{body}</samlp:Response>"
    )
    return base64.b64encode(response.encode()).decode()


@tags("axis:happy-path", "cap:c7", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An unsigned AssumeRoleWithSAML with an assertion signed by the provider's own key returns
    credentials acting as the role session, with Subject, Issuer, Audience and NameQualifier."""
    iam = ctx.client("iam")
    anon = ctx.client("sts", config=Config(signature_version=UNSIGNED, retries={"max_attempts": 1}))

    provider_name = ctx.unique_name("sim2real-saml-idp-")
    entity_id = f"https://idp.example.com/{provider_name}"
    key, cert_b64 = _signing_pair(entity_id)
    provider_arn = iam.create_saml_provider(
        Name=provider_name,
        SAMLMetadataDocument=_metadata(entity_id, cert_b64),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["SAMLProviderArn"]
    ctx.on_cleanup(
        _teardown(lambda: iam.delete_saml_provider(SAMLProviderArn=provider_arn), "NoSuchEntity")
    )
    assert provider_arn == f"arn:aws:iam::{ctx.account}:saml-provider/{provider_name}", (
        f"unexpected SAML provider ARN shape {provider_arn!r}"
    )

    role_name = ctx.unique_name("sim2real-saml-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Federated": provider_arn},
                "Action": "sts:AssumeRoleWithSAML",
                "Condition": {"StringEquals": {"SAML:aud": _AUDIENCE}},
            }
        ],
    }
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    assert role_arn == f"arn:aws:iam::{ctx.account}:role/{role_name}", f"unexpected role ARN shape {role_arn!r}"

    subject = "user-" + provider_name[-12:]
    session = ctx.unique_name("saml-sess-")
    got = None
    delay = 2.0
    for attempt in range(10):
        # A fresh assertion each attempt: the new provider and role take a moment to be usable.
        assertion = _response(
            key, cert_b64, entity_id=entity_id, subject=subject,
            role_attr=f"{role_arn},{provider_arn}", session=session,
        )
        try:
            got = anon.assume_role_with_saml(
                RoleArn=role_arn, PrincipalArn=provider_arn, SAMLAssertion=assertion
            )
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code not in ("AccessDenied", "InvalidIdentityToken") or attempt == 9:
                raise
            time.sleep(delay)
            delay = min(delay * 1.5, 10.0)
    assert got is not None, "AssumeRoleWithSAML never answered"

    expected_arn = f"arn:aws:sts::{ctx.account}:assumed-role/{role_name}/{session}"
    assert got["AssumedRoleUser"]["Arn"] == expected_arn, (
        f"expected AssumedRoleUser.Arn {expected_arn!r}, got {got['AssumedRoleUser']['Arn']!r}"
    )
    assert got["Subject"] == subject, f"expected Subject {subject!r}, got {got['Subject']!r}"
    assert got["SubjectType"] == "persistent", f"expected SubjectType 'persistent', got {got['SubjectType']!r}"
    assert got["Issuer"] == entity_id, f"expected Issuer {entity_id!r}, got {got['Issuer']!r}"
    assert got["Audience"] == _AUDIENCE, f"expected Audience {_AUDIENCE!r}, got {got['Audience']!r}"
    qualifier = base64.b64encode(
        hashlib.sha1(f"{entity_id}{ctx.account}/{provider_name}".encode()).digest()
    ).decode()
    assert got["NameQualifier"] == qualifier, (
        f"expected NameQualifier Base64(SHA1(issuer + account + '/' + provider)) {qualifier!r}, "
        f"got {got['NameQualifier']!r}"
    )

    creds = got["Credentials"]
    assert re.fullmatch(r"ASIA[A-Z0-9]{16}", creds["AccessKeyId"]), (
        f"expected a temporary ASIA access key id, got one of {len(creds['AccessKeyId'])} chars"
    )
    token_len = len(creds["SessionToken"])
    assert token_len >= 100, f"expected a session token of plausible length, got {token_len} chars"
    assert creds["Expiration"] > datetime.now(timezone.utc), "expected the credentials to expire in the future"
    session_sts = ctx.client(
        "sts",
        creds={
            "aws_access_key_id": creds["AccessKeyId"],
            "aws_secret_access_key": creds["SecretAccessKey"],
            "aws_session_token": creds["SessionToken"],
        },
    )
    who = session_sts.get_caller_identity()
    assert who["Arn"] == expected_arn, f"expected the vended credentials to act as {expected_arn!r}, got {who['Arn']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
