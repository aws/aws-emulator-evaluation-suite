"""ca-certificate-in-use-by-tls-inspection-delete-rejected."""
from __future__ import annotations

import datetime
import re
import time

from botocore.exceptions import ClientError
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from behavioral_harness import tags

CHECK = "ca-certificate-in-use-by-tls-inspection-delete-rejected"
GROUP = "tls-inspection"
SERVICES = ["acm", "network-firewall"]


def _self_signed_ca(common_name: str) -> tuple[bytes, bytes]:
    """A PEM CA certificate and its PEM private key, signed by itself."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Example Inspection"),
        x509.NameAttribute(NameOID.COMMON_NAME, common_name),
    ])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(hours=1))
        .not_valid_after(now + datetime.timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True, content_commitment=False, key_encipherment=False,
                data_encipherment=False, key_agreement=False, key_cert_sign=True,
                crl_sign=True, encipher_only=False, decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .sign(key, hashes.SHA256())
    )
    key_pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption(),
    )
    return cert.public_bytes(serialization.Encoding.PEM), key_pem


def _in_use_by(acm, cert_arn: str) -> list[str]:
    return acm.describe_certificate(CertificateArn=cert_arn)["Certificate"].get("InUseBy", [])


def _poll(read, done, what: str, budget_s: float):
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} within {budget_s}s; last read {value!r}")
        time.sleep(2)


def _delete_certificate(acm, cert_arn: str, budget_s: float = 180.0) -> None:
    """Wait for ACM to report the certificate unused, then delete it once."""
    try:
        _poll(lambda: _in_use_by(acm, cert_arn), lambda u: u == [],
              "the certificate still reported a user", budget_s)
        acm.delete_certificate(CertificateArn=cert_arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _delete_tls_and_wait(nfw, arn: str, budget_s: float = 240.0) -> None:
    """Delete the TLS inspection configuration, then read until it is gone."""
    try:
        nfw.delete_tls_inspection_configuration(TLSInspectionConfigurationArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + budget_s
    while True:
        try:
            nfw.describe_tls_inspection_configuration(TLSInspectionConfigurationArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"TLS inspection configuration still readable after {budget_s}s")
        time.sleep(2)


def _masked(message: str, cert_arn: str, account: str) -> str:
    """The message with the run's certificate ARN and account replaced by placeholders."""
    return message.replace(cert_arn, "<certificate-arn>").replace(account, "<account>")


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the refusal ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An imported CA certificate that a TLS inspection configuration names is in use: ACM lists
    the configuration as its user and refuses its delete until the configuration is deleted.

    Reference: https://docs.aws.amazon.com/network-firewall/latest/developerguide/tls-inspection-certificate-requirements.html
    """
    acm = ctx.client("acm")
    nfw = ctx.client("network-firewall")
    name = ctx.unique_name("sim2real-xsvc-nfwtls-")

    cert_pem, key_pem = _self_signed_ca(f"{name}.example.com")
    cert_arn = acm.import_certificate(
        Certificate=cert_pem,
        PrivateKey=key_pem,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["CertificateArn"]
    ctx.on_cleanup(lambda c=cert_arn: _delete_certificate(acm, c))
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:acm:{re.escape(ctx.region)}:{ctx.account}:certificate/"
        r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", cert_arn,
    ), "ImportCertificate returned an ARN that is not a certificate ARN in this account and Region"

    assert _in_use_by(acm, cert_arn) == [], "a newly imported certificate already reports a user"

    created = nfw.create_tls_inspection_configuration(
        TLSInspectionConfigurationName=name,
        TLSInspectionConfiguration={"ServerCertificateConfigurations": [{
            "CertificateAuthorityArn": cert_arn,
            "Scopes": [{
                "Sources": [{"AddressDefinition": "10.40.0.0/16"}],
                "Destinations": [{"AddressDefinition": "198.51.100.0/24"}],
                "SourcePorts": [{"FromPort": 0, "ToPort": 65535}],
                "DestinationPorts": [{"FromPort": 443, "ToPort": 443}],
                "Protocols": [6],
            }],
        }]},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["TLSInspectionConfigurationResponse"]
    tls_arn = created["TLSInspectionConfigurationArn"]
    ctx.on_cleanup(lambda a=tls_arn: _delete_tls_and_wait(nfw, a))
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:network-firewall:{re.escape(ctx.region)}:{ctx.account}"
        rf":tls-configuration/{re.escape(name)}", tls_arn,
    ), "CreateTLSInspectionConfiguration returned an ARN that is not this configuration's"

    described = nfw.describe_tls_inspection_configuration(TLSInspectionConfigurationArn=tls_arn)
    named = [
        c.get("CertificateAuthorityArn")
        for c in described["TLSInspectionConfiguration"]["ServerCertificateConfigurations"]
    ]
    assert named == [cert_arn], f"the configuration names CA certificate(s) {len(named)}, not the import"

    users = _poll(lambda: _in_use_by(acm, cert_arn), lambda u: tls_arn in u,
                  "ACM did not list the TLS inspection configuration as a user", 120.0)
    assert users == [tls_arn], f"ACM lists {len(users)} user(s); the configuration among them"

    got = _refusal(lambda: acm.delete_certificate(CertificateArn=cert_arn))
    assert got == (
        "ResourceInUseException", f"Certificate {cert_arn} in account {ctx.account} is in use."
    ), f"deleting the certificate in use gave {got[0]!r}: {_masked(got[1], cert_arn, ctx.account)!r}"
    status = acm.describe_certificate(CertificateArn=cert_arn)["Certificate"]["Status"]
    assert status == "ISSUED", f"the refused delete left the certificate {status!r}"

    _delete_tls_and_wait(nfw, tls_arn)
    _poll(lambda: _in_use_by(acm, cert_arn), lambda u: u == [],
          "ACM still listed a user after the configuration was deleted", 180.0)

    acm.delete_certificate(CertificateArn=cert_arn)
    gone = _refusal(lambda: acm.describe_certificate(CertificateArn=cert_arn))
    assert gone == (
        "ResourceNotFoundException", f"Could not find certificate {cert_arn}."
    ), f"describing the deleted certificate gave {gone[0]!r}: {_masked(gone[1], cert_arn, ctx.account)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
