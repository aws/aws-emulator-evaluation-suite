"""assume-role-with-saml-returns-role-id-and-assumed-role-arn."""
from __future__ import annotations

import base64
import datetime as dt
import hashlib
import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "assume-role-with-saml-returns-role-id-and-assumed-role-arn"
GROUP = "saml-federation"
SERVICES = ["sts"]

_SAML_NS = "urn:oasis:names:tc:SAML:2.0:assertion"
_DS_NS = "http://www.w3.org/2000/09/xmldsig#"
_EXC_C14N = "http://www.w3.org/2001/10/xml-exc-c14n#"
_RECIPIENT = "https://signin.aws.amazon.com/saml"
_ATTR = "https://aws.amazon.com/SAML/Attributes/"
# A freshly created provider or role trust is refused until IAM changes propagate to STS.
_NOT_YET = ("InvalidIdentityToken", "AccessDenied")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _stamp(t: dt.datetime) -> str:
    return t.strftime("%Y-%m-%dT%H:%M:%SZ")


def _signing_identity():
    """A fresh RSA key and the self-signed certificate the provider metadata publishes."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "idp.example.com")])
    start = dt.datetime.now(dt.timezone.utc) - dt.timedelta(hours=1)
    cert = (
        x509.CertificateBuilder().subject_name(subject).issuer_name(subject)
        .public_key(key.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(start).not_valid_after(start + dt.timedelta(days=2))
        .sign(key, hashes.SHA256())
    )
    return key, base64.b64encode(cert.public_bytes(serialization.Encoding.DER)).decode()


def _metadata(entity_id: str, cert_b64: str) -> str:
    return (
        f'<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="{entity_id}">'
        '<md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">'
        f'<md:KeyDescriptor use="signing"><ds:KeyInfo xmlns:ds="{_DS_NS}"><ds:X509Data>'
        f"<ds:X509Certificate>{cert_b64}</ds:X509Certificate></ds:X509Data></ds:KeyInfo>"
        "</md:KeyDescriptor>"
        '<md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" '
        'Location="https://idp.example.com/sso"/>'
        "</md:IDPSSODescriptor></md:EntityDescriptor>"
    )


def _assertion(aid: str, entity_id: str, name_id: str, role_pair: str, session: str,
               signature: str) -> str:
    """The assertion written directly in exclusive canonical form: one namespace declaration on
    the root, attributes in sorted order, explicit end tags and no whitespace between elements."""
    now = dt.datetime.now(dt.timezone.utc)
    issued, until = _stamp(now - dt.timedelta(minutes=1)), _stamp(now + dt.timedelta(minutes=10))
    return "".join([
        f'<saml:Assertion xmlns:saml="{_SAML_NS}" ID="{aid}" IssueInstant="{issued}" Version="2.0">',
        f"<saml:Issuer>{entity_id}</saml:Issuer>",
        signature,
        "<saml:Subject>",
        '<saml:NameID Format="urn:oasis:names:tc:SAML:2.0:nameid-format:persistent">',
        f"{name_id}</saml:NameID>",
        '<saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer">',
        f'<saml:SubjectConfirmationData NotOnOrAfter="{until}" Recipient="{_RECIPIENT}">',
        "</saml:SubjectConfirmationData></saml:SubjectConfirmation></saml:Subject>",
        f'<saml:Conditions NotBefore="{issued}" NotOnOrAfter="{until}">',
        "<saml:AudienceRestriction><saml:Audience>urn:amazon:webservices</saml:Audience>",
        "</saml:AudienceRestriction></saml:Conditions>",
        f'<saml:AuthnStatement AuthnInstant="{issued}"><saml:AuthnContext>',
        "<saml:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:Password",
        "</saml:AuthnContextClassRef></saml:AuthnContext></saml:AuthnStatement>",
        "<saml:AttributeStatement>",
        f'<saml:Attribute Name="{_ATTR}Role"><saml:AttributeValue>{role_pair}',
        "</saml:AttributeValue></saml:Attribute>",
        f'<saml:Attribute Name="{_ATTR}RoleSessionName"><saml:AttributeValue>{session}',
        "</saml:AttributeValue></saml:Attribute>",
        "</saml:AttributeStatement></saml:Assertion>",
    ])


def _signed_response(key, cert_b64: str, entity_id: str, name_id: str, role_pair: str,
                     session: str) -> str:
    """A base64 SAML Response whose assertion carries an enveloped RSA-SHA256 signature."""
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding

    aid = "_" + uuid.uuid4().hex
    bare = _assertion(aid, entity_id, name_id, role_pair, session, "")
    digest = base64.b64encode(hashlib.sha256(bare.encode()).digest()).decode()
    signed_info = "".join([
        f'<ds:SignedInfo xmlns:ds="{_DS_NS}">',
        f'<ds:CanonicalizationMethod Algorithm="{_EXC_C14N}"></ds:CanonicalizationMethod>',
        '<ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256">',
        "</ds:SignatureMethod>",
        f'<ds:Reference URI="#{aid}"><ds:Transforms>',
        f'<ds:Transform Algorithm="{_DS_NS}enveloped-signature"></ds:Transform>',
        f'<ds:Transform Algorithm="{_EXC_C14N}"></ds:Transform></ds:Transforms>',
        '<ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"></ds:DigestMethod>',
        f"<ds:DigestValue>{digest}</ds:DigestValue></ds:Reference></ds:SignedInfo>",
    ])
    value = base64.b64encode(
        key.sign(signed_info.encode(), padding.PKCS1v15(), hashes.SHA256())
    ).decode()
    signature = (
        f'<ds:Signature xmlns:ds="{_DS_NS}">{signed_info}'
        f"<ds:SignatureValue>{value}</ds:SignatureValue>"
        f"<ds:KeyInfo><ds:X509Data><ds:X509Certificate>{cert_b64}</ds:X509Certificate>"
        "</ds:X509Data></ds:KeyInfo></ds:Signature>"
    )
    response = (
        '<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" '
        f'Destination="{_RECIPIENT}" ID="_{uuid.uuid4().hex}" '
        f'IssueInstant="{_stamp(dt.datetime.now(dt.timezone.utc))}" Version="2.0">'
        f'<saml:Issuer xmlns:saml="{_SAML_NS}">{entity_id}</saml:Issuer>'
        '<samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success">'
        "</samlp:StatusCode></samlp:Status>"
        + _assertion(aid, entity_id, name_id, role_pair, session, signature)
        + "</samlp:Response>"
    )
    return base64.b64encode(response.encode()).decode()


def _until_trusted(fn):
    """``fn()`` once the new provider and role trust are visible to STS; bounded retries."""
    delay = 1.0
    for attempt in range(10):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in _NOT_YET or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 8.0)
    raise AssertionError("unreachable")


@tags("axis:happy-path", "cap:c7", "concern:representation", "plane:control")
def run(ctx) -> None:
    """AssumeRoleWithSAML returns AssumedRoleUser naming the role's own RoleId and an assumed-role
    ARN for the asserted session, plus a NameQualifier hashed from issuer, account and provider;
    the returned credentials then act as exactly that assumed-role identity.

    Reference: https://docs.aws.amazon.com/STS/latest/APIReference/API_AssumeRoleWithSAML.html
    Reference: https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_providers_create_saml_assertions.html
    """
    iam = ctx.client("iam")
    key, cert_b64 = _signing_identity()
    entity_id = f"https://idp.example.com/{uuid.uuid4().hex}"
    provider = ctx.unique_name("sim2real-saml-ids-")
    provider_arn = iam.create_saml_provider(
        SAMLMetadataDocument=_metadata(entity_id, cert_b64), Name=provider,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["SAMLProviderArn"]
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_saml_provider(SAMLProviderArn=provider_arn), "NoSuchEntity"))
    assert provider_arn == f"arn:aws:iam::{ctx.account}:saml-provider/{provider}", (
        f"CreateSAMLProvider returned an ARN of another form: {provider_arn!r}"
    )

    role = ctx.unique_name("sim2real-saml-ids-")
    trust = json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Federated": provider_arn},
            "Action": "sts:AssumeRoleWithSAML",
            "Condition": {"StringEquals": {"SAML:aud": _RECIPIENT}},
        }],
    })
    iam.create_role(RoleName=role, AssumeRolePolicyDocument=trust,
                    Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    role_read = iam.get_role(RoleName=role)["Role"]
    role_id, role_arn = role_read["RoleId"], role_read["Arn"]
    assert re.fullmatch(r"AROA[A-Z0-9]{16,}", role_id), (
        f"RoleId is not a role unique id (AROA and 16+ upper-case alphanumerics): {len(role_id)} chars"
    )

    session = "federated-analyst"
    name_id = f"analyst-{uuid.uuid4().hex[:12]}"
    sts = ctx.client("sts")
    out = _until_trusted(lambda: sts.assume_role_with_saml(
        RoleArn=role_arn, PrincipalArn=provider_arn, DurationSeconds=900,
        SAMLAssertion=_signed_response(
            key, cert_b64, entity_id, name_id, f"{role_arn},{provider_arn}", session),
    ))

    user = out["AssumedRoleUser"]
    want_arn = f"arn:aws:sts::{ctx.account}:assumed-role/{role}/{session}"
    assert user["AssumedRoleId"] == f"{role_id}:{session}", (
        f"AssumedRoleId is {user['AssumedRoleId']!r}; expected the role's RoleId, ':', the session"
    )
    assert user["Arn"] == want_arn, f"AssumedRoleUser.Arn is {user['Arn']!r}, expected {want_arn!r}"
    qualifier = base64.b64encode(
        hashlib.sha1(f"{entity_id}{ctx.account}/{provider}".encode()).digest()
    ).decode()
    seen = (out["Issuer"], out["Audience"], out["Subject"], out["SubjectType"], out["NameQualifier"])
    assert seen == (entity_id, _RECIPIENT, name_id, "persistent", qualifier), (
        f"Issuer/Audience/Subject/SubjectType/NameQualifier were {seen!r}"
    )

    creds = out["Credentials"]
    who = ctx.client("sts", creds={
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"],
    }).get_caller_identity()
    assert (who["UserId"], who["Arn"], who["Account"]) == (user["AssumedRoleId"], want_arn, ctx.account), (
        f"the SAML session resolves to {who['Arn']!r} (user id matches: "
        f"{who['UserId'] == user['AssumedRoleId']})"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
