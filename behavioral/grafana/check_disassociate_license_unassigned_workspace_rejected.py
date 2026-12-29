"""disassociate-license-unassigned-workspace-rejected."""
from __future__ import annotations

import hashlib

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "disassociate-license-unassigned-workspace-rejected"
GROUP = "licensing"
SERVICES = ["grafana"]


def _absent_workspace_id(ctx) -> str:
    """g- and ten hex digits taken from this run's unique name, so no workspace carries it."""
    seed = ctx.unique_name("sim2real-lic-")
    return "g-" + hashlib.sha256(seed.encode()).hexdigest()[:10]


def _code_and_message(fn):
    """The refusal ``fn`` raises as (code, message); an accepted call is a failure in itself."""
    try:
        out = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message")
    raise AssertionError(f"expected a refusal, got a success: {out!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DisassociateLicense refuses a licenseType outside ENTERPRISE|ENTERPRISE_FREE_TRIAL with
    ValidationException, and for ENTERPRISE and ENTERPRISE_FREE_TRIAL on a workspace that does
    not exist answers ResourceNotFoundException; DescribeWorkspace still finds no such workspace.
    """
    grafana = ctx.client("grafana")
    workspace_id = _absent_workspace_id(ctx)

    code, message = _code_and_message(
        lambda: grafana.disassociate_license(workspaceId=workspace_id, licenseType="STANDARD")
    )
    assert code == "ValidationException", (
        f"licenseType STANDARD on {workspace_id!r} gave {code!r}: {message!r}"
    )
    want = "License type requested is invalid. Requested license type: STANDARD"
    assert message == want, f"enum refusal message was {message!r}, expected {want!r}"

    want = f"Workspace with id={workspace_id} of account={ctx.account} does not exist."
    for license_type in ("ENTERPRISE", "ENTERPRISE_FREE_TRIAL"):
        code, message = _code_and_message(
            lambda lt=license_type: grafana.disassociate_license(
                workspaceId=workspace_id, licenseType=lt
            )
        )
        assert code == "ResourceNotFoundException", (
            f"licenseType {license_type} on an absent workspace gave {code!r}: {message!r}"
        )
        assert message == want, f"{license_type} message was {message!r}, expected {want!r}"

    code, message = _code_and_message(lambda: grafana.describe_workspace(workspaceId=workspace_id))
    assert code == "ResourceNotFoundException", (
        f"DescribeWorkspace after the refused disassociation gave {code!r}: {message!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
