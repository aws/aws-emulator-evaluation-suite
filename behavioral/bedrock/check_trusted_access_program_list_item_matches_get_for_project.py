"""trusted-access-program-list-item-matches-get-for-project."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "trusted-access-program-list-item-matches-get-for-project"
GROUP = "projects"
SERVICES = ["bedrock"]

PROGRAM = "anthropic-edc"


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


def _summaries(br, project_id: str) -> list:
    """Every program summary resolved for one project, following nextToken if one comes back."""
    out: list = []
    kwargs = {"projectIdentifier": project_id}
    while True:
        page = br.list_trusted_access_programs(**kwargs)
        out.extend(page["programSummaries"])
        token = page.get("nextToken")
        if not token:
            return out
        kwargs["nextToken"] = token


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """For a project opted out of a program, each ListTrustedAccessPrograms item equals
    GetTrustedAccessProgram for that program and project, field for field, ordered by id.

    Reference: https://docs.aws.amazon.com/bedrock/latest/APIReference/API_ListTrustedAccessPrograms.html
    Reference: https://docs.aws.amazon.com/bedrock/latest/APIReference/API_GetTrustedAccessProgram.html
    """
    br = ctx.client("bedrock")
    name = ctx.unique_name("sim2real-behav-bedrock-tap-")

    created = br.create_project(name=name, tags=[{"key": "sim2real", "value": CHECK}])
    project_id = created["id"]
    ctx.on_cleanup(_gone_ok(
        lambda pid=project_id: br.archive_project(projectIdentifier=pid), "ResourceNotFoundException"
    ))
    project_arn = created["arn"]
    assert re.fullmatch(r"proj_[a-zA-Z0-9_-]{1,59}", project_id), (
        f"the new project's id is not a generated proj_ id: {len(project_id)} chars"
    )
    assert re.fullmatch(
        rf"arn:aws(-[^:]+)?:bedrock:{re.escape(ctx.region)}:{ctx.account}:project/{re.escape(project_id)}",
        project_arn,
    ), f"the project's ARN does not name the project id: {len(project_arn)} chars"

    put = br.put_trusted_access_program_project_enrollment(
        programIdentifier=PROGRAM, projectIdentifier=project_id, optIn="disabled"
    )
    assert put["optIn"] == "disabled", f"the project opt-out answered optIn {put['optIn']!r}"

    listed = _summaries(br, project_id)
    ids = [s["programId"] for s in listed]
    assert PROGRAM in ids, f"the project's program list does not include {PROGRAM!r}: {ids!r}"
    assert ids == sorted(ids), f"programs are not ordered by program id: {ids!r}"
    assert len(set(ids)) == len(ids), f"a program is listed twice: {ids!r}"

    mine = next(s for s in listed if s["programId"] == PROGRAM)
    assert mine["optIn"] == "disabled", (
        f"the list resolves {PROGRAM!r} for the opted-out project as {mine['optIn']!r}"
    )
    assert mine["resolvedFor"].get("projectArn") == project_arn, (
        f"the list item resolves for {sorted(mine['resolvedFor'])!r} keys, not the project's ARN"
    )

    for summary in listed:
        got = br.get_trusted_access_program(
            programIdentifier=summary["programId"], projectIdentifier=project_id
        )
        got.pop("ResponseMetadata", None)
        differs = sorted(k for k in set(got) | set(summary) if got.get(k) != summary.get(k))
        assert not differs, (
            f"for program {summary['programId']!r} the list item and Get disagree on {differs!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
