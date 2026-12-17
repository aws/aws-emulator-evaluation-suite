"""acm-delete-attached-smime-certificate-rejected."""
from __future__ import annotations

import datetime
import re
import time

from botocore.exceptions import ClientError
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from behavioral_harness import tags

CHECK = "acm-delete-attached-smime-certificate-rejected"
GROUP = "identity-certificate"
SERVICES = ["acm", "sesv2"]

_BASELINE_TAG = {"Key": "sim2real-infra-dns-baseline", "Value": "true"}


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _baseline_domain(route53, ses) -> str:
    """Apex of the public zone carrying the DNS baseline tag, verified in SES."""
    for page in route53.get_paginator("list_hosted_zones").paginate():
        for zone in page["HostedZones"]:
            if zone["Config"].get("PrivateZone"):
                continue
            zone_id = zone["Id"].rsplit("/", 1)[-1]
            found = route53.list_tags_for_resource(ResourceType="hostedzone", ResourceId=zone_id)
            if _BASELINE_TAG in found["ResourceTagSet"]["Tags"]:
                domain = zone["Name"].rstrip(".")
                status = ses.get_email_identity(EmailIdentity=domain)["VerificationStatus"]
                assert status == "SUCCESS", f"the baseline domain reads VerificationStatus {status!r}"
                return domain
    raise AssertionError(
        "no public hosted zone carries the DNS baseline tag, so the account has no verified sending domain"
    )


def _smime_certificate(address: str):
    """A self-signed RSA 2048 S/MIME certificate whose SAN is ``address``: (cert PEM, key PEM, notAfter)."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0)
    not_after = now + datetime.timedelta(days=30)
    # A common name holds at most 64 characters; the SAN carries the full address.
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "S/MIME sender")])
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(hours=1))
        .not_valid_after(not_after)
        .add_extension(x509.SubjectAlternativeName([x509.RFC822Name(address)]), critical=False)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True, content_commitment=True, key_encipherment=True,
                data_encipherment=False, key_agreement=False, key_cert_sign=False,
                crl_sign=False, encipher_only=False, decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.EMAIL_PROTECTION]), critical=False)
        .sign(key, hashes.SHA256())
    )
    cert_pem = cert.public_bytes(serialization.Encoding.PEM)
    key_pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption(),
    )
    return cert_pem, key_pem, not_after


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a call that succeeds fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _associations(ses, identity: str) -> list:
    out = []
    token = None
    while True:
        kwargs = {"EmailIdentity": identity}
        if token:
            kwargs["NextToken"] = token
        page = ses.list_email_identity_certificates(**kwargs)
        out.extend(page["Certificates"])
        token = page.get("NextToken")
        if not token:
            return out


def _poll(read, done, what: str, budget_s: float):
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} within {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _disassociate(ses, identity: str) -> None:
    """Remove the association and wait until the identity lists none."""
    try:
        ses.disassociate_email_identity_certificate(EmailIdentity=identity)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise
    _poll(lambda: _associations(ses, identity), lambda v: v == [],
          "the certificate association was not removed", 120.0)


def _delete_certificate(acm, cert_arn: str, budget_s: float = 120.0) -> None:
    """Delete the certificate once ACM no longer lists a user of it."""
    try:
        _poll(
            lambda: acm.describe_certificate(CertificateArn=cert_arn)["Certificate"].get("InUseBy", []),
            lambda v: v == [], "ACM still lists the certificate as in use", budget_s,
        )
        acm.delete_certificate(CertificateArn=cert_arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _budget(ctx, want: float) -> float:
    left = ctx.time_left()
    return want if left is None else max(5.0, min(want, left - 90.0))


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:negative-classes",
    "plane:control",
    "requires:dns-baseline",
)
def run(ctx) -> None:
    """ACM refuses to delete an imported S/MIME certificate while an SES email identity holds it,
    leaving it in place; once the identity releases it, the identical delete succeeds.

    Reference: https://docs.aws.amazon.com/ses/latest/dg/send-email-authentication-smime.html
    """
    acm = ctx.client("acm")
    ses = ctx.client("sesv2")
    domain = _baseline_domain(ctx.client("route53"), ses)

    identity = f"{ctx.unique_name('sim2real-xsvc-smime-')}@{domain}".lower()
    ses.create_email_identity(EmailIdentity=identity, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(
        lambda: ses.delete_email_identity(EmailIdentity=identity), "NotFoundException"
    ))
    verified = ses.get_email_identity(EmailIdentity=identity)
    assert verified["VerifiedForSendingStatus"] is True, (
        f"an address under the verified domain is not verified for sending: {verified['VerificationStatus']!r}"
    )

    cert_pem, key_pem, _ = _smime_certificate(identity)
    cert_arn = acm.import_certificate(
        Certificate=cert_pem, PrivateKey=key_pem, Tags=[{"Key": "sim2real", "Value": CHECK}]
    )["CertificateArn"]
    ctx.on_cleanup(lambda: _delete_certificate(acm, cert_arn))
    arn_form = re.fullmatch(
        rf"arn:(aws[\w-]*):acm:{re.escape(ctx.region)}:{ctx.account}:certificate/[0-9a-f-]{{36}}", cert_arn
    )
    assert arn_form, "ImportCertificate returned an ARN outside the acm certificate form for this account and Region"
    partition = arn_form.group(1)
    imported = acm.describe_certificate(CertificateArn=cert_arn)["Certificate"]
    assert imported["Type"] == "IMPORTED", f"ACM reports certificate type {imported['Type']!r}"

    ses.associate_email_identity_certificate(EmailIdentity=identity, CertificateArn=cert_arn)
    ctx.on_cleanup(lambda: _disassociate(ses, identity))

    final = _poll(
        lambda: _associations(ses, identity),
        lambda v: len(v) == 1 and v[0]["Status"] == "ACTIVE",
        "the association did not become ACTIVE", _budget(ctx, 300.0),
    )
    assert final[0]["CertificateArn"] == cert_arn, "the association names another certificate"

    in_use = _poll(
        lambda: acm.describe_certificate(CertificateArn=cert_arn)["Certificate"].get("InUseBy", []),
        lambda v: v != [], "ACM never listed a user of the attached certificate", _budget(ctx, 120.0),
    )
    ses_prefix = f"arn:{partition}:ses:{ctx.region}:{ctx.account}:identity/"
    # ACM names the holder by an SES-internal identity resource id, not by the address.
    assert len(in_use) == 1 and re.fullmatch(rf"{re.escape(ses_prefix)}[0-9a-f]{{16}}/[0-9]+", in_use[0]), (
        f"ACM InUseBy while attached lists {len(in_use)} user(s); expected one SES identity resource "
        "of this account and Region"
    )
    held = _refusal(lambda: acm.delete_certificate(CertificateArn=cert_arn))
    expected_held = ("ResourceInUseException", f"Certificate {cert_arn} in account {ctx.account} is in use.")
    assert held == expected_held, f"deleting the attached certificate: expected {expected_held!r}, got {held!r}"
    still = acm.describe_certificate(CertificateArn=cert_arn)["Certificate"]
    assert still["InUseBy"] == in_use, (
        f"after the refused delete ACM lists {len(still['InUseBy'])} user(s), not the same SES identity resource"
    )
    attached = _associations(ses, identity)
    assert [(c["CertificateArn"], c["Status"]) for c in attached] == [(cert_arn, "ACTIVE")], (
        f"after the refused delete the identity lists {attached!r}"
    )

    _disassociate(ses, identity)
    _poll(
        lambda: acm.describe_certificate(CertificateArn=cert_arn)["Certificate"].get("InUseBy", []),
        lambda v: v == [], "ACM still lists the certificate as in use after detaching",
        _budget(ctx, 180.0),
    )
    acm.delete_certificate(CertificateArn=cert_arn)
    gone = _refusal(lambda: acm.describe_certificate(CertificateArn=cert_arn))
    expected_gone = ("ResourceNotFoundException", f"Could not find certificate {cert_arn}.")
    assert gone == expected_gone, f"reading the deleted certificate: expected {expected_gone!r}, got {gone!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
