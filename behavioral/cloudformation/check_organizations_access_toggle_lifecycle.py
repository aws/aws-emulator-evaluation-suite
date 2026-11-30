"""organizations-access-toggle-lifecycle."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "organizations-access-toggle-lifecycle"
GROUP = 'organizations'
SERVICES = ['cloudformation']


def _error_code(fn):
    """Call fn(); return botocore Error.Code if a ClientError is raised, else None."""
    try:
        fn()
    except ClientError as exc:
        return exc.response.get("Error", {}).get("Code")
    return None


# sweep:never — with management credentials it changes organization-wide or management-account state; it runs only in an isolated organization lab account
@tags("axis:happy-path", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control", "sweep:never")
def run(ctx) -> None:
    """Activate/DeactivateOrganizationsAccess show ENABLED/DISABLED in DescribeOrganizationsAccess at once;
    an account that is not the management or a delegated-admin account gets ValidationError from Describe
    and Activate, and Describe still fails afterwards."""
    cf = ctx.client("cloudformation")

    initial_err = _error_code(lambda: cf.describe_organizations_access())
    if initial_err is not None:
        assert initial_err == "ValidationError", (
            f"expected a non-management/non-delegated-admin account to be refused with "
            f"ValidationError on DescribeOrganizationsAccess, got {initial_err!r}"
        )
        activate_code = _error_code(lambda: cf.activate_organizations_access())
        assert activate_code == "ValidationError", (
            f"expected ActivateOrganizationsAccess to be refused identically to the describe "
            f"call, got {activate_code!r}"
        )
        after_err = _error_code(lambda: cf.describe_organizations_access())
        assert after_err == "ValidationError", (
            f"expected the refused activation to have had no effect, i.e. describe still "
            f"refused with ValidationError, got {after_err!r}"
        )
        return

    initial = cf.describe_organizations_access()
    initial_status = initial.get("Status")
    assert initial_status in {"ENABLED", "DISABLED"}, f"unexpected Status {initial_status!r} in {initial}"

    activate_code = _error_code(lambda: cf.activate_organizations_access())
    if activate_code is None:
        if initial_status == "DISABLED":
            ctx.on_cleanup(lambda: cf.deactivate_organizations_access())
        else:
            ctx.on_cleanup(lambda: cf.activate_organizations_access())

        after_activate = cf.describe_organizations_access()
        assert after_activate["Status"] == "ENABLED", (
            f"expected ENABLED after ActivateOrganizationsAccess, got {after_activate}"
        )

        cf.deactivate_organizations_access()
        after_deactivate = cf.describe_organizations_access()
        assert after_deactivate["Status"] == "DISABLED", (
            f"expected DISABLED after DeactivateOrganizationsAccess, got {after_deactivate}"
        )
    else:
        # A management/delegated-admin account whose ActivateOrganizationsAccess is still
        # refused for some other reason (e.g. an SCP) — the refusal must leave state untouched.
        unchanged = cf.describe_organizations_access()
        assert unchanged["Status"] == initial_status, (
            f"expected Status to stay {initial_status!r} after a refused activation "
            f"(code={activate_code!r}), got {unchanged}"
        )

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
