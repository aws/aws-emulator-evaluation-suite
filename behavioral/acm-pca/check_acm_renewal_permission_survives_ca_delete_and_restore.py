"""acm-renewal-permission-survives-ca-delete-and-restore."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "acm-renewal-permission-survives-ca-delete-and-restore"
GROUP = "permissions"
SERVICES = ["acm-pca"]

_ACM = "acm.amazonaws.com"
_RENEWAL_ACTIONS = ["IssueCertificate", "GetCertificate", "ListPermissions"]


def _refusal(call):
    """(Error.Code, Error.Message) of the ClientError ``call`` raises; a success raises."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _status(pca, arn):
    described = pca.describe_certificate_authority(CertificateAuthorityArn=arn)
    return described["CertificateAuthority"]["Status"]


def _until_status(pca, arn, want):
    deadline = time.monotonic() + 120
    while (status := _status(pca, arn)) != want:
        if time.monotonic() > deadline:
            raise AssertionError(f"CA stayed {status!r}, expected {want!r}")
        time.sleep(2)


def _retire_ca(pca, arn):
    """Delete with the shortest restore window unless already DELETED, then wait for DELETED."""
    try:
        status = _status(pca, arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    if status == "DELETED":
        return
    if status == "ACTIVE":
        pca.update_certificate_authority(CertificateAuthorityArn=arn, Status="DISABLED")
    pca.delete_certificate_authority(CertificateAuthorityArn=arn, PermanentDeletionTimeInDays=7)
    # Bounded below the suite's cleanup budget.
    deadline = time.monotonic() + 45
    while (status := _status(pca, arn)) != "DELETED":
        if time.monotonic() > deadline:
            raise AssertionError(f"CA left in {status!r} instead of DELETED after its delete")
        time.sleep(2)


def _acm_grants(pca, arn):
    pages = pca.get_paginator("list_permissions").paginate(CertificateAuthorityArn=arn)
    return [p for page in pages for p in page["Permissions"] if p.get("Principal") == _ACM]


def _listed_grant(pca, arn):
    """The ACM grant on the CA, polled until ListPermissions shows exactly one."""
    deadline = time.monotonic() + 60
    while len(grants := _acm_grants(pca, arn)) != 1:
        if time.monotonic() > deadline:
            raise AssertionError(f"expected one ACM permission on the CA, listed {grants!r}")
        time.sleep(2)
    return grants[0]


@tags(
    "axis:happy-path", "cap:c1", "cap:c4", "concern:negative-classes", "concern:representation",
    "plane:control",
)
def run(ctx) -> None:
    """A CA's ACM renewal permission is held while the CA is DELETED, where ListPermissions and
    DeletePermission are refused with InvalidStateException, and returns unchanged on restore
    until it is deleted.

    Reference: https://docs.aws.amazon.com/privateca/latest/userguide/assign-permissions.html
    Reference: https://docs.aws.amazon.com/privateca/latest/userguide/PCARestoreCA.html
    """
    pca = ctx.client("acm-pca")
    arn = pca.create_certificate_authority(
        CertificateAuthorityConfiguration={
            "KeyAlgorithm": "RSA_2048",
            "SigningAlgorithm": "SHA256WITHRSA",
            "Subject": {"CommonName": ctx.unique_name("sim2real-pca-perm-")},
        },
        CertificateAuthorityType="ROOT",
        UsageMode="SHORT_LIVED_CERTIFICATE",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["CertificateAuthorityArn"]
    ctx.on_cleanup(lambda a=arn: _retire_ca(pca, a))
    _until_status(pca, arn, "PENDING_CERTIFICATE")

    pca.create_permission(
        CertificateAuthorityArn=arn, Principal=_ACM, SourceAccount=ctx.account, Actions=_RENEWAL_ACTIONS
    )
    granted = _listed_grant(pca, arn)
    assert sorted(granted["Actions"]) == sorted(_RENEWAL_ACTIONS), f"listed actions {granted['Actions']!r}"
    assert granted["SourceAccount"] == ctx.account, (
        f"listed SourceAccount has {len(granted.get('SourceAccount', ''))} chars, not the caller's account"
    )
    statements = json.loads(granted["Policy"])["Statement"]
    assert len(statements) == 1, f"the grant's policy has {len(statements)} statements, expected 1"
    statement = statements[0]
    assert statement["Effect"] == "Allow" and statement["Principal"] == {"Service": _ACM}, (
        f"the grant's policy statement allows {statement.get('Principal')!r} with {statement.get('Effect')!r}"
    )
    assert sorted(statement["Action"]) == sorted(f"acm-pca:{a}" for a in _RENEWAL_ACTIONS), (
        f"the grant's policy allows {statement['Action']!r}"
    )
    assert statement["Resource"] == arn, "the grant's policy names a resource other than this CA"
    assert statement["Condition"] == {"StringEquals": {"aws:SourceAccount": ctx.account}}, (
        f"the grant's policy condition keys are {sorted(statement.get('Condition', {}))!r}"
    )

    pca.delete_certificate_authority(CertificateAuthorityArn=arn, PermanentDeletionTimeInDays=7)
    _until_status(pca, arn, "DELETED")

    deleted_msg = "The certificate authority is in the DELETED state and must be restored to complete this action."
    listed = _refusal(lambda: pca.list_permissions(CertificateAuthorityArn=arn))
    assert listed == ("InvalidStateException", deleted_msg), f"ListPermissions on a DELETED CA answered {listed!r}"
    revoked = _refusal(lambda: pca.delete_permission(CertificateAuthorityArn=arn, Principal=_ACM))
    assert revoked == ("InvalidStateException", deleted_msg), (
        f"DeletePermission on a DELETED CA answered {revoked!r}"
    )

    pca.restore_certificate_authority(CertificateAuthorityArn=arn)
    _until_status(pca, arn, "PENDING_CERTIFICATE")

    restored = _listed_grant(pca, arn)
    assert restored == granted, (
        "the ACM permission changed across delete and restore: "
        f"actions {restored.get('Actions')!r}, created {restored.get('CreatedAt')!r} "
        f"vs {granted.get('CreatedAt')!r}"
    )

    pca.delete_permission(CertificateAuthorityArn=arn, Principal=_ACM)
    deadline = time.monotonic() + 60
    while remaining := _acm_grants(pca, arn):
        if time.monotonic() > deadline:
            raise AssertionError(f"the ACM permission is still listed after DeletePermission: {remaining!r}")
        time.sleep(2)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
