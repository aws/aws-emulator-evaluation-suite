"""invite-members-dedup-idempotent."""
from __future__ import annotations

import hashlib

from behavioral_harness import tags

CHECK = "invite-members-dedup-idempotent"
GROUP = "ordering"
SERVICES = ["guardduty"]


# sweep:never — InviteMembers sends a GuardDuty membership invitation to a 12-digit account the run does not own, which may belong to a stranger
@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control", "resource:account-singleton:guardduty-detector", "sweep:never")
def run(ctx) -> None:
    """Two InviteMembers calls in a row for the same account leave exactly one member
    record on the administrator side, which settles at RelationshipStatus
    EmailVerificationFailed for a placeholder account at an unreachable email domain."""
    gd = ctx.client("guardduty")
    detector_id = _ensure_detector(ctx)
    account_id = _fake_account_id(ctx, "invite-dedup")
    email = f"sim2real+{account_id}@example.com"

    create_resp = gd.create_members(
        DetectorId=detector_id, AccountDetails=[{"AccountId": account_id, "Email": email}]
    )
    assert create_resp["UnprocessedAccounts"] == [], (
        f"setup failed: CreateMembers rejected {account_id}: {create_resp['UnprocessedAccounts']}"
    )
    ctx.on_cleanup(lambda: gd.delete_members(DetectorId=detector_id, AccountIds=[account_id]))

    gd.invite_members(DetectorId=detector_id, AccountIds=[account_id], DisableEmailNotification=True)
    gd.invite_members(DetectorId=detector_id, AccountIds=[account_id], DisableEmailNotification=True)

    members = gd.get_members(DetectorId=detector_id, AccountIds=[account_id])["Members"]
    assert len(members) == 1, (
        f"expected exactly one member record for {account_id} after two InviteMembers "
        f"calls, got {len(members)}"
    )
    # The email domain can never be confirmed against a real mailbox, so GuardDuty
    # settles the (still single, non-duplicated) pending invitation at
    # "EmailVerificationFailed".
    assert members[0]["RelationshipStatus"] == "EmailVerificationFailed", (
        "expected RelationshipStatus 'EmailVerificationFailed' after InviteMembers with an "
        f"unreachable email domain, got {members[0]['RelationshipStatus']!r}"
    )


def _ensure_detector(ctx) -> str:
    from botocore.exceptions import ClientError

    gd = ctx.client("guardduty")
    try:
        detector_id = gd.create_detector(Enable=True)["DetectorId"]
        created = True
    except ClientError as e:
        if e.response["Error"]["Code"] != "BadRequestException":
            raise
        ids = gd.list_detectors().get("DetectorIds", [])
        if not ids:
            raise
        detector_id = ids[0]
        created = False
    if created:
        ctx.on_cleanup(lambda: gd.delete_detector(DetectorId=detector_id))
    return detector_id


def _fake_account_id(ctx, salt: str) -> str:
    digest = hashlib.sha256(ctx.unique_name(salt).encode()).hexdigest()
    num = int(digest, 16) % 900000000000 + 100000000000
    return str(num)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
