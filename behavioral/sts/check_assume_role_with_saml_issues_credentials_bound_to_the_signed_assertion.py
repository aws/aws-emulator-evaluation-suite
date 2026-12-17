"""assume-role-with-saml-issues-credentials-bound-to-the-signed-assertion."""
from __future__ import annotations

import base64
import datetime
import email.utils
import hashlib
import json
import re
import time
import uuid

from botocore.exceptions import ClientError
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.x509.oid import NameOID

from behavioral_harness import tags

CHECK = "assume-role-with-saml-issues-credentials-bound-to-the-signed-assertion"
GROUP = "saml-federation"
SERVICES = ["sts"]

NS_SAML = "urn:oasis:names:tc:SAML:2.0:assertion"
NS_SAMLP = "urn:oasis:names:tc:SAML:2.0:protocol"
NS_MD = "urn:oasis:names:tc:SAML:2.0:metadata"
NS_DS = "http://www.w3.org/2000/09/xmldsig#"
EXC_C14N = "http://www.w3.org/2001/10/xml-exc-c14n#"
SP_RECIPIENT = "https://signin.aws.amazon.com/saml"
PERSISTENT = "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent"
ATTR_ROLE = "https://aws.amazon.com/SAML/Attributes/Role"
ATTR_SESSION = "https://aws.amazon.com/SAML/Attributes/RoleSessionName"
SESSION_SECONDS = 900


def _esc(text: str, attr: bool = False) -> str:
    out = text.replace("&", "&amp;").replace("<", "&lt;")
    if attr:
        return out.replace('"', "&quot;")
    return out.replace(">", "&gt;")


def _el(tag: str, attrs: dict | None = None, *children: str) -> str:
    """One element serialized as Exclusive XML Canonicalization writes it (no prefixed attributes)."""
    attrs = attrs or {}
    decls = sorted((k, v) for k, v in attrs.items() if k.startswith("xmlns"))
    plain = sorted((k, v) for k, v in attrs.items() if not k.startswith("xmlns"))
    head = "".join(f' {k}="{_esc(v, attr=True)}"' for k, v in decls + plain)
    return f"<{tag}{head}>{''.join(children)}</{tag}>"


def _text(tag: str, value: str, attrs: dict | None = None) -> str:
    return _el(tag, attrs, _esc(value))


def _stamp(moment: datetime.datetime) -> str:
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


def _signing_identity(common_name: str):
    """A fresh RSA key and the self-signed certificate the provider metadata publishes."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=30))
        .sign(key, hashes.SHA256())
    )
    der = cert.public_bytes(serialization.Encoding.DER)
    return key, base64.b64encode(der).decode()


def _metadata(entity_id: str, cert_b64: str) -> str:
    key_info = _el(
        "ds:KeyInfo", {"xmlns:ds": NS_DS},
        _el("ds:X509Data", None, _text("ds:X509Certificate", cert_b64)),
    )
    idp = _el(
        "md:IDPSSODescriptor", {"protocolSupportEnumeration": NS_SAMLP},
        _el("md:KeyDescriptor", {"use": "signing"}, key_info),
        _text("md:NameIDFormat", PERSISTENT),
        _el("md:SingleSignOnService", {
            "Binding": "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST",
            "Location": "https://example.com/sso",
        }),
    )
    return _el("md:EntityDescriptor", {"xmlns:md": NS_MD, "entityID": entity_id}, idp)


def _signed_response(key, issuer: str, subject: str, role_arn: str, provider_arn: str,
                     session_name: str) -> str:
    """A base64 SAML response whose assertion carries an enveloped RSA-SHA256 signature."""
    now = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0)
    later = now + datetime.timedelta(minutes=5)
    assertion_id = "_" + uuid.uuid4().hex

    def attribute(name: str, value: str) -> str:
        return _el("saml:Attribute", {"Name": name}, _text("saml:AttributeValue", value))

    body = [
        _el("saml:Subject", None,
            _text("saml:NameID", subject, {"Format": PERSISTENT}),
            _el("saml:SubjectConfirmation", {"Method": "urn:oasis:names:tc:SAML:2.0:cm:bearer"},
                _el("saml:SubjectConfirmationData",
                    {"NotOnOrAfter": _stamp(later), "Recipient": SP_RECIPIENT}))),
        _el("saml:Conditions", {"NotBefore": _stamp(now - datetime.timedelta(minutes=1)),
                                "NotOnOrAfter": _stamp(later)},
            _el("saml:AudienceRestriction", None, _text("saml:Audience", SP_RECIPIENT))),
        _el("saml:AuthnStatement", {"AuthnInstant": _stamp(now), "SessionIndex": assertion_id},
            _el("saml:AuthnContext", None, _text(
                "saml:AuthnContextClassRef",
                "urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport"))),
        _el("saml:AttributeStatement", None,
            attribute(ATTR_ROLE, f"{role_arn},{provider_arn}"),
            attribute(ATTR_SESSION, session_name)),
    ]
    issuer_el = _text("saml:Issuer", issuer)
    assertion_attrs = {"xmlns:saml": NS_SAML, "ID": assertion_id,
                       "IssueInstant": _stamp(now), "Version": "2.0"}
    unsigned = _el("saml:Assertion", assertion_attrs, issuer_el, *body)
    digest = base64.b64encode(hashlib.sha256(unsigned.encode()).digest()).decode()

    signed_info = _el(
        "ds:SignedInfo", {"xmlns:ds": NS_DS},
        _el("ds:CanonicalizationMethod", {"Algorithm": EXC_C14N}),
        _el("ds:SignatureMethod", {"Algorithm": "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"}),
        _el("ds:Reference", {"URI": "#" + assertion_id},
            _el("ds:Transforms", None,
                _el("ds:Transform", {"Algorithm": "http://www.w3.org/2000/09/xmldsig#enveloped-signature"}),
                _el("ds:Transform", {"Algorithm": EXC_C14N})),
            _el("ds:DigestMethod", {"Algorithm": "http://www.w3.org/2001/04/xmlenc#sha256"}),
            _text("ds:DigestValue", digest)),
    )
    sig_bytes = key.sign(signed_info.encode(), padding.PKCS1v15(), hashes.SHA256())
    signature = _el("ds:Signature", {"xmlns:ds": NS_DS}, signed_info,
                    _text("ds:SignatureValue", base64.b64encode(sig_bytes).decode()))
    assertion = _el("saml:Assertion", assertion_attrs, issuer_el, signature, *body)

    response = _el(
        "samlp:Response",
        {"xmlns:samlp": NS_SAMLP, "xmlns:saml": NS_SAML, "ID": "_" + uuid.uuid4().hex,
         "IssueInstant": _stamp(now), "Version": "2.0", "Destination": SP_RECIPIENT},
        _text("saml:Issuer", issuer),
        _el("samlp:Status", None,
            _el("samlp:StatusCode", {"Value": "urn:oasis:names:tc:SAML:2.0:status:Success"})),
        assertion,
    )
    return base64.b64encode(response.encode()).decode()


def _assume(sts, key, issuer: str, subject: str, role_arn: str, provider_arn: str,
            session_name: str) -> dict:
    """AssumeRoleWithSAML with a freshly signed assertion, retried while the new role and
    provider propagate."""
    seen = []
    for attempt in range(10):
        try:
            return sts.assume_role_with_saml(
                RoleArn=role_arn, PrincipalArn=provider_arn,
                SAMLAssertion=_signed_response(key, issuer, subject, role_arn, provider_arn,
                                               session_name),
                DurationSeconds=SESSION_SECONDS,
            )
        except ClientError as exc:
            seen.append(exc.response["Error"]["Code"])
            if seen[-1] not in ("InvalidIdentityToken", "AccessDenied") or attempt == 9:
                raise
            time.sleep(min(2.0 * (attempt + 1), 8.0))
    raise AssertionError(f"AssumeRoleWithSAML never succeeded: {seen!r}")


def _refused(sts, role_arn: str, provider_arn: str, saml_response: str) -> dict:
    """The error AssumeRoleWithSAML answers for an assertion that must not be honoured."""
    try:
        sts.assume_role_with_saml(RoleArn=role_arn, PrincipalArn=provider_arn,
                                  SAMLAssertion=saml_response, DurationSeconds=SESSION_SECONDS)
    except ClientError as exc:
        return exc.response["Error"]
    raise AssertionError("AssumeRoleWithSAML honoured an assertion whose signature does not hold")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


@tags("axis:happy-path", "cap:c7", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """A correctly signed SAML response yields working credentials for the role, echoing the
    assertion's subject, issuer, recipient and NameQualifier hash; the same assertion signed by an
    unpublished key, or altered after signing, is refused.

    Reference: https://docs.aws.amazon.com/STS/latest/APIReference/API_AssumeRoleWithSAML.html
    """
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    marker = [{"Key": "sim2real", "Value": CHECK}]

    provider_name = ctx.unique_name("sim2real-saml-idp-")
    issuer = f"https://example.com/saml/{provider_name}"
    key, cert_b64 = _signing_identity(provider_name)
    provider_arn = iam.create_saml_provider(
        Name=provider_name, SAMLMetadataDocument=_metadata(issuer, cert_b64), Tags=marker
    )["SAMLProviderArn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_saml_provider(SAMLProviderArn=provider_arn),
                             "NoSuchEntity"))
    assert provider_arn == f"arn:aws:iam::{ctx.account}:saml-provider/{provider_name}", (
        f"CreateSAMLProvider returned an ARN of unexpected shape: {provider_arn!r}"
    )

    role_name = ctx.unique_name("sim2real-saml-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Federated": provider_arn},
            "Action": "sts:AssumeRoleWithSAML",
            "Condition": {"StringEquals": {"SAML:aud": SP_RECIPIENT}},
        }],
    }
    role = iam.create_role(RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
                           Tags=marker)["Role"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    assert re.fullmatch(r"AROA[A-Z0-9]+", role["RoleId"]), (
        f"CreateRole returned a RoleId of unexpected shape: {role['RoleId']!r}"
    )

    subject = "user-" + uuid.uuid4().hex[:12]
    session_name = "saml-" + uuid.uuid4().hex[:10]
    granted = _assume(sts, key, issuer, subject, role["Arn"], provider_arn, session_name)
    served_at = email.utils.parsedate_to_datetime(
        granted["ResponseMetadata"]["HTTPHeaders"]["date"])

    assert granted["Subject"] == subject, (
        f"Subject was {granted.get('Subject')!r}, expected the NameID {subject!r}"
    )
    assert granted["SubjectType"] == "persistent", (
        f"SubjectType was {granted.get('SubjectType')!r}, expected the prefix-stripped 'persistent'"
    )
    assert granted["Issuer"] == issuer, f"Issuer was {granted.get('Issuer')!r}, expected {issuer!r}"
    assert granted["Audience"] == SP_RECIPIENT, (
        f"Audience was {granted.get('Audience')!r}, expected the assertion's Recipient"
    )
    qualifier = base64.b64encode(
        hashlib.sha1((issuer + ctx.account + "/" + provider_name).encode()).digest()
    ).decode()
    assert granted["NameQualifier"] == qualifier, (
        f"NameQualifier was {granted.get('NameQualifier')!r}, expected "
        f"BASE64(SHA1(issuer + account + '/' + provider name)) = {qualifier!r}"
    )
    expected_arn = f"arn:aws:sts::{ctx.account}:assumed-role/{role_name}/{session_name}"
    user = granted["AssumedRoleUser"]
    assert user["Arn"] == expected_arn, f"AssumedRoleUser.Arn has the wrong shape: {user['Arn']!r}"
    assert user["AssumedRoleId"] == f"{role['RoleId']}:{session_name}", (
        f"AssumedRoleId is not '<role id>:<session name>': {user['AssumedRoleId']!r}"
    )

    creds = granted["Credentials"]
    remaining = (creds["Expiration"] - served_at).total_seconds()
    assert SESSION_SECONDS - 60 <= remaining <= SESSION_SECONDS + 60, (
        f"credentials expire {remaining:.0f}s after the response Date, expected {SESSION_SECONDS}s"
    )
    assert creds["AccessKeyId"].startswith("ASIA"), "the access key id is not a temporary ASIA key"

    session = ctx.client("sts", creds={
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"],
    })
    who = None
    for attempt in range(10):
        try:
            who = session.get_caller_identity()
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidClientTokenId" or attempt == 9:
                raise
            time.sleep(2.0)
    assert who["Arn"] == expected_arn, f"the session signs as {who['Arn']!r}, not the SAML role session"
    assert who["UserId"] == user["AssumedRoleId"], (
        f"GetCallerIdentity UserId {who['UserId']!r} differs from the AssumedRoleId"
    )
    assert who["Account"] == ctx.account, "the session belongs to another account"

    # The same assertion signed by a key the provider metadata does not publish is refused.
    stranger, _ = _signing_identity(provider_name)
    forged = _signed_response(stranger, issuer, subject, role["Arn"], provider_arn, session_name)
    err = _refused(sts, role["Arn"], provider_arn, forged)
    assert (err["Code"], err["Message"]) == ("InvalidIdentityToken", "Response signature invalid"), (
        f"a foreign-key signature was refused with {err!r}"
    )

    # A correctly signed assertion whose subject is altered after signing is refused.
    signed = base64.b64decode(
        _signed_response(key, issuer, subject, role["Arn"], provider_arn, session_name)).decode()
    altered = signed.replace(f">{subject}<", f">{subject}x<")
    assert altered != signed, "the subject was not found in the signed assertion"
    err = _refused(sts, role["Arn"], provider_arn, base64.b64encode(altered.encode()).decode())
    assert (err["Code"], err["Message"]) == ("InvalidIdentityToken", "Response signature invalid"), (
        f"an assertion altered after signing was refused with {err!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
