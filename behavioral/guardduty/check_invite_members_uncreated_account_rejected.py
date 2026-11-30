"""invite-members-uncreated-account-rejected."""
from __future__ import annotations

import hashlib

from behavioral_harness import tags

CHECK = "invite-members-uncreated-account-rejected"
GROUP = "overly-permissive"
SERVICES = ["guardduty"]


# sweep:never — InviteMembers sends a GuardDuty membership invitation to a 12-digit account the run does not own, which may belong to a stranger
@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control", "resource:account-singleton:guardduty-detector", "sweep:never")
def run(ctx) -> None:
    """InviteMembers returns an account never added by CreateMembers in
    UnprocessedAccounts with a reason and adds no member record for it, while an account
    created in the same batch is processed and settles at a pending relationship status."""
    gd = ctx.client("guardduty")
    detector_id = _ensure_detector(ctx)

    created_account = _fake_account_id(ctx, "invite-neg-created")
    uncreated_account = _fake_account_id(ctx, "invite-neg-uncreated")
    email = f"sim2real+{created_account}@example.com"

    create_resp = gd.create_members(
        DetectorId=detector_id, AccountDetails=[{"AccountId": created_account, "Email": email}]
    )
    assert create_resp["UnprocessedAccounts"] == [], (
        f"setup failed: CreateMembers rejected {created_account}: "
        f"{create_resp['UnprocessedAccounts']}"
    )
    ctx.on_cleanup(lambda: gd.delete_members(DetectorId=detector_id, AccountIds=[created_account]))

    invite_resp = gd.invite_members(
        DetectorId=detector_id,
        AccountIds=[created_account, uncreated_account],
        DisableEmailNotification=True,
    )
    unprocessed_by_id = {u["AccountId"]: u for u in invite_resp["UnprocessedAccounts"]}

    # Negative: the never-created account is rejected, with no member record.
    assert uncreated_account in unprocessed_by_id, (
        f"expected {uncreated_account} (never CreateMembers'd) in UnprocessedAccounts, "
        f"got {invite_resp['UnprocessedAccounts']}"
    )
    assert unprocessed_by_id[uncreated_account].get("Result"), (
        f"expected a rejection reason/result message for {uncreated_account}, "
        f"got {unprocessed_by_id[uncreated_account]!r}"
    )
    stray_members = gd.get_members(DetectorId=detector_id, AccountIds=[uncreated_account])
    assert stray_members["Members"] == [], (
        f"a member record was created for {uncreated_account} despite it never "
        "being registered via CreateMembers"
    )

    # Positive control: the properly-created sibling account in the SAME batch
    # call still succeeds and reaches RelationshipStatus Invited.
    assert created_account not in unprocessed_by_id, (
        f"expected {created_account} (properly CreateMembers'd) to succeed, but it "
        f"was rejected: {invite_resp['UnprocessedAccounts']}"
    )
    good_members = gd.get_members(DetectorId=detector_id, AccountIds=[created_account])["Members"]
    # A fabricated account ID/email means GuardDuty can settle the invitation at
    # "Invited" OR stay in email-verification limbo ("EmailVerificationInProgress")
    # since the email can never be confirmed against a real account -- either is
    # proof the positive-control account was accepted and processed (not
    # rejected into UnprocessedAccounts like its sibling).
    pending_statuses = {"Invited", "EmailVerificationInProgress", "EmailVerificationFailed"}
    assert len(good_members) == 1 and good_members[0]["RelationshipStatus"] in pending_statuses, (
        f"expected {created_account} to reach a pending-invitation status in "
        f"{pending_statuses}, got {good_members}"
    )


def _ensure_detector(ctx) -> str:
    from botocore.exceptions import ClientError

    gd = ctx.client("guardduty")
    try:
        detector_id = gd.create_detector(Enable=True, Tags={"sim2real-check": CHECK})["DetectorId"]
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
