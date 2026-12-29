"""assume-role-with-saml-duration-above-role-max-session-duration-rejected."""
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

CHECK = "assume-role-with-saml-duration-above-role-max-session-duration-rejected"
GROUP = "credential-issuance"
SERVICES = ["sts"]

_SIGNIN = "https://signin.aws.amazon.com/saml"
_NS_ASSERTION = "urn:oasis:names:tc:SAML:2.0:assertion"
_NS_PROTOCOL = "urn:oasis:names:tc:SAML:2.0:protocol"
_NS_DSIG = "http://www.w3.org/2000/09/xmldsig#"
_EXC_C14N = "http://www.w3.org/2001/10/xml-exc-c14n#"
_ROLE_ATTR = "https://aws.amazon.com/SAML/Attributes/Role"
_NAME_ATTR = "https://aws.amazon.com/SAML/Attributes/RoleSessionName"
_ROLE_MAX_S = 3600
_RAISED_MAX_S = 7200
_SLACK_S = 30
# A new provider answers the first while STS cannot see it yet, a new trust policy the second.
_NOT_YET_TRUSTED = frozenset({"InvalidIdentityToken", "AccessDenied"})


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


def _signing_identity(issuer: str):
    """An RSA key with a one-day self-signed certificate naming ``issuer``."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, issuer[:64])])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(hours=1))
        .not_valid_after(now + datetime.timedelta(days=1))
        .sign(key, hashes.SHA256())
    )
    return key, base64.b64encode(cert.public_bytes(serialization.Encoding.DER)).decode()


def _idp_metadata(issuer: str, cert_b64: str) -> str:
    return (
        f'<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="{issuer}">'
        f'<md:IDPSSODescriptor protocolSupportEnumeration="{_NS_PROTOCOL}">'
        f'<md:KeyDescriptor use="signing"><ds:KeyInfo xmlns:ds="{_NS_DSIG}"><ds:X509Data>'
        f"<ds:X509Certificate>{cert_b64}</ds:X509Certificate></ds:X509Data></ds:KeyInfo>"
        f"</md:KeyDescriptor>"
        f'<md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" '
        f'Location="https://idp.example.com/sso"/>'
        f"</md:IDPSSODescriptor></md:EntityDescriptor>"
    )


def _stamp(t: datetime.datetime) -> str:
    return t.strftime("%Y-%m-%dT%H:%M:%SZ")


def _signed_response(key, issuer: str, role_arn: str, provider_arn: str, session: str) -> str:
    """A base64 SAML response whose assertion is signed (enveloped, exclusive c14n, RSA-SHA256).

    The assertion body is written already in canonical form, so its digest is over these bytes.
    """
    now = datetime.datetime.now(datetime.timezone.utc)
    issued, later = _stamp(now), _stamp(now + datetime.timedelta(minutes=5))
    before = _stamp(now - datetime.timedelta(minutes=1))
    assertion_id = "_" + uuid.uuid4().hex
    head = (
        f'<saml:Assertion xmlns:saml="{_NS_ASSERTION}" ID="{assertion_id}" '
        f'IssueInstant="{issued}" Version="2.0"><saml:Issuer>{issuer}</saml:Issuer>'
    )
    body = (
        "<saml:Subject>"
        '<saml:NameID Format="urn:oasis:names:tc:SAML:2.0:nameid-format:persistent">'
        f"{session}</saml:NameID>"
        '<saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer">'
        f'<saml:SubjectConfirmationData NotOnOrAfter="{later}" Recipient="{_SIGNIN}">'
        "</saml:SubjectConfirmationData></saml:SubjectConfirmation></saml:Subject>"
        f'<saml:Conditions NotBefore="{before}" NotOnOrAfter="{later}">'
        f"<saml:AudienceRestriction><saml:Audience>{_SIGNIN}</saml:Audience>"
        "</saml:AudienceRestriction></saml:Conditions>"
        f'<saml:AuthnStatement AuthnInstant="{issued}" SessionIndex="{assertion_id}">'
        "<saml:AuthnContext><saml:AuthnContextClassRef>"
        "urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport"
        "</saml:AuthnContextClassRef></saml:AuthnContext></saml:AuthnStatement>"
        "<saml:AttributeStatement>"
        f'<saml:Attribute Name="{_ROLE_ATTR}"><saml:AttributeValue>{role_arn},{provider_arn}'
        "</saml:AttributeValue></saml:Attribute>"
        f'<saml:Attribute Name="{_NAME_ATTR}"><saml:AttributeValue>{session}'
        "</saml:AttributeValue></saml:Attribute>"
        "</saml:AttributeStatement></saml:Assertion>"
    )
    digest = base64.b64encode(hashlib.sha256((head + body).encode()).digest()).decode()
    signed_info = (
        f'<ds:SignedInfo xmlns:ds="{_NS_DSIG}">'
        f'<ds:CanonicalizationMethod Algorithm="{_EXC_C14N}"></ds:CanonicalizationMethod>'
        '<ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256">'
        "</ds:SignatureMethod>"
        f'<ds:Reference URI="#{assertion_id}"><ds:Transforms>'
        f'<ds:Transform Algorithm="{_NS_DSIG}enveloped-signature"></ds:Transform>'
        f'<ds:Transform Algorithm="{_EXC_C14N}"></ds:Transform></ds:Transforms>'
        '<ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"></ds:DigestMethod>'
        f"<ds:DigestValue>{digest}</ds:DigestValue></ds:Reference></ds:SignedInfo>"
    )
    value = base64.b64encode(
        key.sign(signed_info.encode(), padding.PKCS1v15(), hashes.SHA256())
    ).decode()
    signature = (
        f'<ds:Signature xmlns:ds="{_NS_DSIG}">{signed_info}'
        f"<ds:SignatureValue>{value}</ds:SignatureValue></ds:Signature>"
    )
    response = (
        f'<samlp:Response xmlns:samlp="{_NS_PROTOCOL}" Destination="{_SIGNIN}" '
        f'ID="_{uuid.uuid4().hex}" IssueInstant="{issued}" Version="2.0">'
        f'<saml:Issuer xmlns:saml="{_NS_ASSERTION}">{issuer}</saml:Issuer>'
        '<samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/>'
        "</samlp:Status>"
        f"{head}{signature}{body}</samlp:Response>"
    )
    return base64.b64encode(response.encode()).decode()


def _refusal(call) -> tuple[str, str]:
    """(code, message) of the ClientError ``call`` raises; an accepted call fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"the exchange was accepted instead of refused: {answer!r}")


def _settled(ctx, call, codes: frozenset, attempts: int = 9):
    """``call()``, repeated with backoff while freshly written IAM state still answers one of
    ``codes``."""
    pause = 1.0
    for n in range(attempts):
        try:
            return call()
        except ClientError as exc:
            left = ctx.time_left()
            left = 600.0 if left is None else left
            if exc.response["Error"]["Code"] not in codes or n == attempts - 1 or left < pause + 45:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 16.0)
    raise AssertionError("unreachable")


@tags("axis:rejection", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """AssumeRoleWithSAML refuses a DurationSeconds above the role's MaxSessionDuration with a
    ValidationError, grants one at the maximum, and grants the refused value once the maximum rises.

    Reference: https://docs.aws.amazon.com/STS/latest/APIReference/API_AssumeRoleWithSAML.html
    """
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    role = ctx.unique_name("sim2real-behav-saml-max-")
    provider = ctx.unique_name("sim2real-behav-saml-idp-")
    issuer = f"https://idp.example.com/{provider}"
    key, cert_b64 = _signing_identity(issuer)

    provider_arn = iam.create_saml_provider(
        Name=provider,
        SAMLMetadataDocument=_idp_metadata(issuer, cert_b64),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["SAMLProviderArn"]
    ctx.on_cleanup(_teardown(
        lambda a=provider_arn: iam.delete_saml_provider(SAMLProviderArn=a), "NoSuchEntity"
    ))

    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Federated": provider_arn},
            "Action": "sts:AssumeRoleWithSAML",
            "Condition": {"StringEquals": {"SAML:aud": _SIGNIN}},
        }],
    }
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(trust),
        MaxSessionDuration=_ROLE_MAX_S,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=role: iam.delete_role(RoleName=n), "NoSuchEntity"))

    def _exchange(duration: int, session: str):
        return sts.assume_role_with_saml(
            RoleArn=role_arn,
            PrincipalArn=provider_arn,
            SAMLAssertion=_signed_response(key, issuer, role_arn, provider_arn, session),
            DurationSeconds=duration,
        )

    # The legal neighbour: exactly the role's maximum is granted.
    at_max = ctx.unique_name("sim2real-at-max-")
    granted = _settled(ctx, lambda: _exchange(_ROLE_MAX_S, at_max), _NOT_YET_TRUSTED)
    assumed = f"arn:aws:sts::{ctx.account}:assumed-role/{role}/{at_max}"
    assert granted["AssumedRoleUser"]["Arn"] == assumed, (
        f"the granted session is {granted['AssumedRoleUser']['Arn']!r}, expected {assumed!r}"
    )
    left = (granted["Credentials"]["Expiration"]
            - datetime.datetime.now(datetime.timezone.utc)).total_seconds()
    assert _ROLE_MAX_S - _SLACK_S <= left <= _ROLE_MAX_S + _SLACK_S, (
        f"credentials granted for {_ROLE_MAX_S} s expire in {left:.0f} s"
    )

    # One second past the maximum is refused before any session is issued.
    over = _ROLE_MAX_S + 1
    code, message = _refusal(lambda: _exchange(over, ctx.unique_name("sim2real-over-max-")))
    assert (code, message) == (
        "ValidationError", "The requested DurationSeconds exceeds the MaxSessionDuration set for this role."
    ), f"asking {over} s of a role whose maximum is {_ROLE_MAX_S} s gave {code!r}: {message!r}"

    # The refusal follows the role's own setting: raised, the same request is granted.
    iam.update_role(RoleName=role, MaxSessionDuration=_RAISED_MAX_S)
    read_max = iam.get_role(RoleName=role)["Role"]["MaxSessionDuration"]
    assert read_max == _RAISED_MAX_S, f"GetRole reads MaxSessionDuration {read_max!r}"
    raised_name = ctx.unique_name("sim2real-raised-")
    raised = _settled(ctx, lambda: _exchange(over, raised_name), frozenset({"ValidationError"}))
    left = (raised["Credentials"]["Expiration"]
            - datetime.datetime.now(datetime.timezone.utc)).total_seconds()
    assert over - _SLACK_S <= left <= over + _SLACK_S, (
        f"credentials granted for {over} s expire in {left:.0f} s"
    )
    session_sts = ctx.client("sts", creds={
        "aws_access_key_id": raised["Credentials"]["AccessKeyId"],
        "aws_secret_access_key": raised["Credentials"]["SecretAccessKey"],
        "aws_session_token": raised["Credentials"]["SessionToken"],
    })
    who = session_sts.get_caller_identity()["Arn"]
    expected = f"arn:aws:sts::{ctx.account}:assumed-role/{role}/{raised_name}"
    assert who == expected, f"the raised-maximum session calls as {who!r}, expected {expected!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
