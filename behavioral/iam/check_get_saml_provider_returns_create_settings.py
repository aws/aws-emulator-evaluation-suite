"""get-saml-provider-returns-create-settings."""
from __future__ import annotations

import base64
import datetime

from botocore.exceptions import ClientError
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from behavioral_harness import tags

CHECK = "get-saml-provider-returns-create-settings"
GROUP = "saml-provider"
SERVICES = ["iam"]

_CONTEXT = {
    "SubjectSourceKey": "sub",
    "SubjectTypeValue": "user",
    "KeyDefinitionList": [{"SourceKey": "department", "TargetKey": "dept"}],
}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises on anything but the resource's not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the refusal ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _idp_material(common_name: str) -> tuple[str, str]:
    """A signing certificate (base64 DER) and the matching RSA private key in PEM."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    who = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    start = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(hours=1)
    cert = (
        x509.CertificateBuilder()
        .subject_name(who).issuer_name(who)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(start)
        .not_valid_after(start + datetime.timedelta(days=365))
        .sign(key, hashes.SHA256())
    )
    cert_b64 = base64.b64encode(cert.public_bytes(serialization.Encoding.DER)).decode()
    pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption(),
    ).decode()
    return cert_b64, pem


def _metadata(entity: str, cert_b64: str) -> str:
    key_info = (
        '<ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:X509Data>'
        f"<ds:X509Certificate>{cert_b64}</ds:X509Certificate></ds:X509Data></ds:KeyInfo>"
    )
    return (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        f'<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="{entity}">'
        '<md:IDPSSODescriptor WantAuthnRequestsSigned="false" '
        'protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">'
        f'<md:KeyDescriptor use="signing">{key_info}</md:KeyDescriptor>'
        "<md:NameIDFormat>urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified</md:NameIDFormat>"
        '<md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" '
        f'Location="{entity}/login"/>'
        "</md:IDPSSODescriptor></md:EntityDescriptor>"
    )


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """GetSAMLProvider returns the metadata, AssertionEncryptionMode, ContextProvider and tags that
    CreateSAMLProvider set, with the one private key it was given listed, and refuses the provider
    once it is deleted.
    """
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-samlset-")
    cert_b64, pem = _idp_material(name)
    document = _metadata(f"https://idp.example.com/{name}", cert_b64)
    tag_set = {"sim2real": CHECK, "purpose": "settings"}

    arn = iam.create_saml_provider(
        Name=name, SAMLMetadataDocument=document, AssertionEncryptionMode="Allowed",
        AddPrivateKey=pem, ContextProvider=_CONTEXT,
        Tags=[{"Key": k, "Value": v} for k, v in tag_set.items()],
    )["SAMLProviderArn"]
    ctx.on_cleanup(_teardown(
        lambda a=arn: iam.delete_saml_provider(SAMLProviderArn=a), "NoSuchEntity"))
    assert arn == f"arn:aws:iam::{ctx.account}:saml-provider/{name}", (
        f"CreateSAMLProvider returned an ARN of shape {arn.split(':')[:5]!r} ending "
        f"{arn.rsplit('/', 1)[-1]!r}"
    )

    got = iam.get_saml_provider(SAMLProviderArn=arn)
    assert got["SAMLMetadataDocument"] == document, (
        f"the stored metadata ({len(got['SAMLMetadataDocument'])} chars) differs from the "
        f"{len(document)} chars sent"
    )
    assert got.get("AssertionEncryptionMode") == "Allowed", (
        f"AssertionEncryptionMode reads {got.get('AssertionEncryptionMode')!r}, expected 'Allowed'"
    )
    assert got.get("ContextProvider") == _CONTEXT, (
        f"ContextProvider reads {got.get('ContextProvider')!r}, expected {_CONTEXT!r}"
    )
    got_tags = {t["Key"]: t["Value"] for t in got.get("Tags", [])}
    assert got_tags == tag_set, f"Tags read {got_tags!r}, expected {tag_set!r}"
    keys = got.get("PrivateKeyList", [])
    assert len(keys) == 1 and keys[0].get("KeyId"), (
        f"PrivateKeyList holds {len(keys)} entries with key ids "
        f"{[bool(k.get('KeyId')) for k in keys]!r}; one key was added"
    )
    assert "IdentityCenterInstanceArn" not in got, (
        "a provider created without an Identity Center instance reports one"
    )

    iam.delete_saml_provider(SAMLProviderArn=arn)
    gone = _refusal(lambda: iam.get_saml_provider(SAMLProviderArn=arn))
    assert gone == ("NoSuchEntity", f"Manifest not found for arn {arn}"), (
        f"GetSAMLProvider after the delete answered {gone!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
