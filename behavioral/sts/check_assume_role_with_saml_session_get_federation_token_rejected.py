"""assume-role-with-saml-session-get-federation-token-rejected."""
from __future__ import annotations

import base64
import datetime
import hashlib
import json
import time
import uuid

from botocore.exceptions import ClientError
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.x509.oid import NameOID

from behavioral_harness import tags

CHECK = "assume-role-with-saml-session-get-federation-token-rejected"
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
FEDERATED_NAME = "saml-fed"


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


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Credentials from AssumeRoleWithSAML cannot call GetFederationToken, even when the role's
    own policy allows it, while the same session still authenticates GetCallerIdentity.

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
    # The role itself is allowed the call, so only the credential type can refuse it.
    allow = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "sts:GetFederationToken", "Resource": "*"}]}
    iam.put_role_policy(RoleName=role_name, PolicyName="allow-federation",
                        PolicyDocument=json.dumps(allow))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="allow-federation"),
        "NoSuchEntity"))

    session_name = "saml-" + uuid.uuid4().hex[:10]
    granted = _assume(sts, key, issuer, "user-" + uuid.uuid4().hex[:12], role["Arn"],
                      provider_arn, session_name)

    creds = granted["Credentials"]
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
    expected_arn = f"arn:aws:sts::{ctx.account}:assumed-role/{role_name}/{session_name}"
    assert who["Arn"] == expected_arn, (
        f"the SAML session does not sign as its role session: {who['Arn']!r}"
    )

    try:
        minted = session.get_federation_token(Name=FEDERATED_NAME, DurationSeconds=900)
    except ClientError as exc:
        refusal = (exc.response["Error"]["Code"], exc.response["Error"].get("Message"))
    else:
        raise AssertionError(
            "GetFederationToken succeeded with SAML session credentials for federated user "
            f"{minted.get('FederatedUser', {}).get('Arn')!r}"
        )
    assert refusal == ("AccessDenied", "Cannot call GetFederationToken with session credentials"), (
        f"GetFederationToken from a SAML session answered {refusal!r}"
    )

    again = session.get_caller_identity()
    assert again["Arn"] == expected_arn, (
        f"after the refusal the SAML session signs as {again['Arn']!r}, not its role session"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
