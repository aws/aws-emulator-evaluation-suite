"""list-trusted-access-programs-unknown-project-rejected."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-trusted-access-programs-unknown-project-rejected"
GROUP = "projects"
SERVICES = ["bedrock"]


def _gone_ok(undo, *codes: str):
    """A cleanup running ``undo()`` that tolerates only the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in codes:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple:
    """``(code, message)`` of the error ``fn`` raises; a success raises naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, but the call answered {sorted(result)!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListTrustedAccessPrograms resolves participation for a project the account owns and
    refuses a well-formed project id the account never created with ResourceNotFoundException.

    Reference: https://docs.aws.amazon.com/bedrock/latest/APIReference/API_ListTrustedAccessPrograms.html
    """
    br = ctx.client("bedrock")
    name = ctx.unique_name("sim2real-behav-bedrock-tapx-")

    created = br.create_project(name=name, tags=[{"key": "sim2real", "value": CHECK}])
    project_id = created["id"]
    ctx.on_cleanup(_gone_ok(
        lambda pid=project_id: br.archive_project(projectIdentifier=pid), "ResourceNotFoundException"
    ))
    assert re.fullmatch(r"proj_[a-zA-Z0-9_-]{1,59}", project_id), (
        f"the new project's id is not a generated proj_ id: {len(project_id)} chars"
    )
    assert re.fullmatch(
        rf"arn:aws(-[^:]+)?:bedrock:{re.escape(ctx.region)}:{ctx.account}:project/{re.escape(project_id)}",
        created["arn"],
    ), f"the new project's ARN does not name the project id: {len(created['arn'])} chars"

    own = br.list_trusted_access_programs(projectIdentifier=project_id)["programSummaries"]
    assert own, "the account's own project resolves no trusted access programs at all"
    resolved = {s["resolvedFor"].get("projectArn") for s in own}
    assert resolved == {created["arn"]}, (
        f"own-project items resolve for {len(resolved)} distinct project ARNs, expected only the project's"
    )

    # Same shape as a real project id, but never created in this account.
    ghost = project_id[:-1] + ("0" if project_id[-1] != "0" else "1")
    got = _refusal(lambda: br.list_trusted_access_programs(projectIdentifier=ghost))
    assert got == ("ResourceNotFoundException", "The requested project was not found."), (
        f"listing programs for a project that does not exist answered {got!r}"
    )

    still = br.list_trusted_access_programs(projectIdentifier=project_id)["programSummaries"]
    assert sorted(s["programId"] for s in still) == sorted(s["programId"] for s in own), (
        "the refused call changed which programs the real project resolves"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
