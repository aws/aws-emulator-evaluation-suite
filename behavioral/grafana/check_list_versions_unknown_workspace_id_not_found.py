"""list-versions-unknown-workspace-id-not-found."""
from __future__ import annotations

import hashlib
import re

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "list-versions-unknown-workspace-id-not-found"
GROUP = "rejection"
SERVICES = ["grafana"]

_VERSION = re.compile(r"^\d+\.\d+(\.\d+)?$")


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises instead."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call returned {out!r}")


def _unissued_workspace_id(ctx) -> str:
    """A well-formed workspace id (g- and ten hex digits) derived from a fresh unique name."""
    seed = ctx.unique_name("sim2real-ws-")
    return "g-" + hashlib.sha256(seed.encode()).hexdigest()[:10]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListVersions scoped to a well-formed workspace id that names no workspace is refused as not
    found, while the same call without a workspace id lists the versions open to new workspaces.

    Reference: https://docs.aws.amazon.com/grafana/latest/APIReference/API_ListVersions.html
    """
    grafana = ctx.client("grafana")
    ws_id = _unissued_workspace_id(ctx)

    control = grafana.list_versions()["grafanaVersions"]
    assert control, "ListVersions without a workspace id returned no versions"
    malformed = [v for v in control if not isinstance(v, str) or not _VERSION.match(v)]
    assert not malformed, f"ListVersions returned entries that are not version strings: {malformed!r}"
    assert len(set(control)) == len(control), f"ListVersions repeated a version: {control!r}"

    got = _refusal(lambda: grafana.list_versions(workspaceId=ws_id))
    expected = (
        "ResourceNotFoundException",
        f"Workspace with id={ws_id} of account={ctx.account} does not exist.",
    )
    assert got == expected, f"ListVersions for an unknown workspace gave {got!r}, expected {expected!r}"

    # The id still names nothing afterwards: the refused read created no workspace.
    after = _refusal(lambda: grafana.describe_workspace(workspaceId=ws_id))
    assert after == expected, f"DescribeWorkspace of the unknown id gave {after!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
