"""update-workspace-authentication-unknown-workspace-rejected."""
from __future__ import annotations

import hashlib

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-workspace-authentication-unknown-workspace-rejected"
GROUP = "authentication"
SERVICES = ["grafana"]


def _unissued_workspace_id(ctx) -> str:
    """A workspace id that matches ^g-[0-9a-f]{10}$ and that no CreateWorkspace issued."""
    digest = hashlib.sha256(ctx.unique_name("auth-").encode()).hexdigest()
    return "g-" + digest[:10]


def _refusal(fn):
    """The (code, message, error body) of a refused call; a call that succeeds fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", ""), exc.response
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateWorkspaceAuthentication on a well-formed id no workspace holds is
    ResourceNotFoundException naming it, DescribeWorkspaceAuthentication still finds nothing,
    and a malformed id is refused earlier with ValidationException.
    """
    grafana = ctx.client("grafana")
    workspace_id = _unissued_workspace_id(ctx)
    missing = f"Workspace with id={workspace_id} of account={ctx.account} does not exist."

    code, message, body = _refusal(
        lambda: grafana.update_workspace_authentication(
            workspaceId=workspace_id, authenticationProviders=["AWS_SSO"]
        )
    )
    assert (code, message) == ("ResourceNotFoundException", missing), (
        f"update on an unknown workspace answered {(code, message)!r}"
    )
    assert body.get("resourceId") == workspace_id, (
        f"error resourceId {body.get('resourceId')!r}, expected the id that was sent"
    )
    assert body.get("resourceType") == "Workspace", (
        f"error resourceType {body.get('resourceType')!r}, expected 'Workspace'"
    )

    # The refused update must not have left an authentication record behind.
    code, message, _ = _refusal(
        lambda: grafana.describe_workspace_authentication(workspaceId=workspace_id)
    )
    assert (code, message) == ("ResourceNotFoundException", missing), (
        f"authentication read after the refused update answered {(code, message)!r}"
    )

    # One hex digit short of the pattern: refused by validation, before any lookup.
    short_id = workspace_id[:-1]
    code, message, _ = _refusal(
        lambda: grafana.update_workspace_authentication(
            workspaceId=short_id, authenticationProviders=["AWS_SSO"]
        )
    )
    assert (code, message) == (
        "ValidationException",
        "The workspaceId should satisfy the pattern ^g-[0-9a-f]{10}$.",
    ), f"update naming a malformed id answered {(code, message)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
