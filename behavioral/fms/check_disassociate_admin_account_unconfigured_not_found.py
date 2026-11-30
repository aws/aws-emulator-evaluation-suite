"""disassociate-admin-account-unconfigured-not-found."""
from __future__ import annotations

from behavioral_harness import tags

CHECK = "disassociate-admin-account-unconfigured-not-found"
GROUP = "unconfigured-state"
SERVICES = ["fms"]


# sweep:never — with management credentials it changes organization-wide or management-account state; it runs only in an isolated organization lab account
@tags("axis:rejection", "cap:c1", "concern:negative-classes", "identity:standalone", "phase:standalone", "plane:control", "sweep:never")
def run(ctx) -> None:
    """With no Firewall Manager default admin, DisassociateAdminAccount fails with AccessDeniedException whose message
    names the caller's account id and the admin, which an IAM deny never does."""
    fms = ctx.client("fms")
    account_id = ctx.account

    code, message = _error_code_and_message(lambda: fms.disassociate_admin_account())
    shown = (message or "").replace(account_id, "<account>")
    assert code == "AccessDeniedException", f"expected AccessDeniedException, got {code}: {shown}"
    assert message and account_id in message and "admin" in message.lower(), (
        "expected the no-admin-configured refusal to name the caller's account and mention "
        f"'admin', got message={shown!r}"
    )


def _error_code_and_message(fn):
    from botocore.exceptions import ClientError

    try:
        fn()
        return None, None
    except ClientError as e:
        return e.response["Error"]["Code"], e.response["Error"].get("Message")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

