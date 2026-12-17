"""delete-permission-revoked-acm-grant-rejected-after-renewal-grant."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-permission-revoked-acm-grant-rejected-after-renewal-grant"
GROUP = "data-plane"
SERVICES = ["acm", "acm-pca"]

_ACM = "acm.amazonaws.com"
_RENEWAL_ACTIONS = ["IssueCertificate", "GetCertificate", "ListPermissions"]
_SELF_SIGNED_ROOT = "arn:aws:acm-pca:::template/RootCACertificate/V1"


def _wait_for(read, done, *, budget_s, what):
    """Re-read until done(value) holds; raise with the last value once budget_s is spent."""
    give_up = time.monotonic() + budget_s
    seen = None
    while True:
        seen = read()
        if done(seen):
            return seen
        if time.monotonic() > give_up:
            raise AssertionError(f"{what}: not reached in {budget_s}s, last read {seen!r}")
        time.sleep(2)


def _refusal(call):
    """(code, message) of the error call() raises; a success raises, quoting the response."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _ca_status(pca, ca_arn):
    return pca.describe_certificate_authority(CertificateAuthorityArn=ca_arn)["CertificateAuthority"]["Status"]


def _retire_ca(pca, ca_arn):
    """Cleanup: disable the CA if it is ACTIVE, schedule its deletion, and wait for DELETED."""

    def retire():
        give_up = time.monotonic() + 240
        status = None
        while time.monotonic() < give_up:
            try:
                status = _ca_status(pca, ca_arn)
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                    return
                raise
            if status == "DELETED":
                return
            try:
                if status == "ACTIVE":
                    pca.update_certificate_authority(CertificateAuthorityArn=ca_arn, Status="DISABLED")
                elif status != "CREATING":
                    pca.delete_certificate_authority(
                        CertificateAuthorityArn=ca_arn, PermanentDeletionTimeInDays=7
                    )
            except ClientError as exc:
                # A status change still settling answers one of these; read again.
                if exc.response["Error"]["Code"] not in (
                    "InvalidStateException", "ConcurrentModificationException"
                ):
                    raise
            time.sleep(2)
        raise AssertionError(f"private CA did not reach DELETED in 240s; last status {status!r}")

    return retire


def _stand_up_root_ca(ctx, pca):
    """A general-purpose root CA, self-signed into ACTIVE. Returns its ARN."""
    ca_arn = pca.create_certificate_authority(
        CertificateAuthorityConfiguration={
            "KeyAlgorithm": "RSA_2048",
            "SigningAlgorithm": "SHA256WITHRSA",
            "Subject": {"CommonName": ctx.unique_name("sim2real-xsvc-grant-ca")},
        },
        CertificateAuthorityType="ROOT",
        UsageMode="GENERAL_PURPOSE",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["CertificateAuthorityArn"]
    ctx.on_cleanup(_retire_ca(pca, ca_arn))

    _wait_for(lambda: _ca_status(pca, ca_arn), lambda s: s == "PENDING_CERTIFICATE",
              budget_s=180, what="CA awaiting its certificate")
    csr = pca.get_certificate_authority_csr(CertificateAuthorityArn=ca_arn)["Csr"]
    root_arn = pca.issue_certificate(
        CertificateAuthorityArn=ca_arn, Csr=csr.encode(), SigningAlgorithm="SHA256WITHRSA",
        TemplateArn=_SELF_SIGNED_ROOT, Validity={"Type": "YEARS", "Value": 2},
    )["CertificateArn"]

    def root_pem():
        try:
            return pca.get_certificate(CertificateAuthorityArn=ca_arn, CertificateArn=root_arn)["Certificate"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "RequestInProgressException":
                return None
            raise

    pem = _wait_for(root_pem, bool, budget_s=120, what="self-signed root certificate")
    pca.import_certificate_authority_certificate(CertificateAuthorityArn=ca_arn, Certificate=pem.encode())
    _wait_for(lambda: _ca_status(pca, ca_arn), lambda s: s == "ACTIVE", budget_s=120, what="CA ACTIVE")
    return ca_arn


def _grants_to_acm(pca, ca_arn):
    """Every permission the CA lists for the ACM service principal, across pages."""
    pages = pca.get_paginator("list_permissions").paginate(CertificateAuthorityArn=ca_arn)
    return [p for page in pages for p in page["Permissions"] if p["Principal"] == _ACM]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A CA's grant of the three renewal actions to ACM lists once even when repeated, ACM renews a
    certificate from that CA under a new serial while the grant is held, and once DeletePermission
    revokes the grant a second delete is refused with ResourceNotFoundException.
    """
    acm = ctx.client("acm")
    pca = ctx.client("acm-pca")
    ca_arn = _stand_up_root_ca(ctx, pca)
    assert _grants_to_acm(pca, ca_arn) == [], "a new CA already lists a grant to ACM"

    pca.create_permission(CertificateAuthorityArn=ca_arn, Principal=_ACM, Actions=_RENEWAL_ACTIONS)
    ctx.on_cleanup(lambda: _revoke_acm_grant(pca, ca_arn))
    listed = _wait_for(lambda: _grants_to_acm(pca, ca_arn), bool, budget_s=60, what="grant listed")
    assert len(listed) == 1, f"expected one ACM permission, got {listed!r}"
    assert sorted(listed[0]["Actions"]) == sorted(_RENEWAL_ACTIONS), (
        f"listed actions {listed[0]['Actions']!r}, expected {_RENEWAL_ACTIONS!r}"
    )
    assert listed[0]["CertificateAuthorityArn"] == ca_arn, "the permission names another CA"
    assert listed[0]["SourceAccount"] == ctx.account, "the permission's SourceAccount is not the caller's"

    # Repeating the identical grant is accepted and leaves a single grant.
    pca.create_permission(CertificateAuthorityArn=ca_arn, Principal=_ACM, Actions=_RENEWAL_ACTIONS)
    kept = _grants_to_acm(pca, ca_arn)
    assert [sorted(g["Actions"]) for g in kept] == [sorted(_RENEWAL_ACTIONS)], (
        f"the repeated grant changed what the CA lists: {kept!r}"
    )

    domain = f"{ctx.unique_name('sim2real-xsvc-grant')}.example.com".lower()
    cert_arn = acm.request_certificate(
        DomainName=domain, ValidationMethod="DNS", CertificateAuthorityArn=ca_arn,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["CertificateArn"]
    ctx.on_cleanup(lambda: acm.delete_certificate(CertificateArn=cert_arn))
    issued = _wait_for(
        lambda: acm.describe_certificate(CertificateArn=cert_arn)["Certificate"],
        lambda c: c["Status"] in ("ISSUED", "FAILED"), budget_s=240, what="ACM certificate settled",
    )
    assert issued["Status"] == "ISSUED", f"expected ISSUED, got {issued['Status']!r}"
    # After an independent step, the repeated grant still lists as a single grant to ACM.
    later = _grants_to_acm(pca, ca_arn)
    assert [sorted(g["Actions"]) for g in later] == [sorted(_RENEWAL_ACTIONS)], (
        f"after issuance the CA lists {later!r} for ACM, expected one grant of the renewal actions"
    )
    # An exported private certificate becomes eligible for a requested renewal.
    acm.export_certificate(CertificateArn=cert_arn, Passphrase=b"grant-check-passphrase")
    _wait_for(
        lambda: acm.describe_certificate(CertificateArn=cert_arn)["Certificate"]["RenewalEligibility"],
        lambda e: e == "ELIGIBLE", budget_s=120, what="renewal eligibility",
    )
    acm.renew_certificate(CertificateArn=cert_arn)
    renewed = _wait_for(
        lambda: acm.describe_certificate(CertificateArn=cert_arn)["Certificate"],
        lambda c: c.get("RenewalSummary", {}).get("RenewalStatus") in ("SUCCESS", "FAILED"),
        budget_s=300, what="renewal settled",
    )
    assert renewed["RenewalSummary"]["RenewalStatus"] == "SUCCESS", (
        f"renewal under the full grant ended {renewed['RenewalSummary']!r}"
    )
    assert renewed["Serial"] != issued["Serial"], "the renewal kept the original serial"

    pca.delete_permission(CertificateAuthorityArn=ca_arn, Principal=_ACM)
    _wait_for(lambda: _grants_to_acm(pca, ca_arn), lambda g: g == [], budget_s=60, what="grant revoked")
    code, message = _refusal(lambda: pca.delete_permission(CertificateAuthorityArn=ca_arn, Principal=_ACM))
    assert (code, message) == ("ResourceNotFoundException", "Could not find a Permission for specified CA."), (
        f"deleting the revoked grant again answered {code!r}: {message!r}"
    )


def _revoke_acm_grant(pca, ca_arn):
    """Cleanup: revoke the ACM grant unless it is already gone."""
    try:
        pca.delete_permission(CertificateAuthorityArn=ca_arn, Principal=_ACM)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
