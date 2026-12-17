"""list-inference-profiles-archived-project-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-inference-profiles-archived-project-rejected"
GROUP = "projects"
SERVICES = ["bedrock"]

_ARCHIVED_MESSAGE = "The requested project is not active."


def _archive_unless_archived(br, pid: str) -> None:
    """A project is never deleted; archiving it is its end state."""
    try:
        if br.get_project(projectIdentifier=pid)["status"] == "archived":
            return
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    br.archive_project(projectIdentifier=pid)


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a success raises, naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call returned {result!r}")


def _system_ids(br, **scope) -> set[str]:
    """Every SYSTEM_DEFINED profile id listed under ``scope``, across all pages."""
    ids, token = set(), None
    for _ in range(40):
        kwargs = dict(scope, typeEquals="SYSTEM_DEFINED", maxResults=1000)
        if token:
            kwargs["nextToken"] = token
        page = br.list_inference_profiles(**kwargs)
        ids |= {p["inferenceProfileId"] for p in page.get("inferenceProfileSummaries", [])}
        token = page.get("nextToken")
        if not token:
            return ids
    raise AssertionError("ListInferenceProfiles still returned a nextToken after 40 pages")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListInferenceProfiles scoped to an active project lists system-defined profiles, and the
    same call naming that project once archived is refused, while the default scope still lists.

    Reference: https://docs.aws.amazon.com/bedrock/latest/APIReference/API_ListInferenceProfiles.html
    """
    br = ctx.client("bedrock")
    project = br.create_project(
        name=ctx.unique_name("sim2real-proj-iplist-"), tags=[{"key": "sim2real", "value": CHECK}]
    )
    pid = project["id"]
    ctx.on_cleanup(lambda p=pid: _archive_unless_archived(br, p))

    scoped = _system_ids(br, projectIdentifier=pid)
    assert scoped, "an active project's scope lists no system-defined inference profile"

    archived = br.archive_project(projectIdentifier=pid)
    assert archived["status"] == "archived", f"ArchiveProject returned status {archived['status']!r}"
    assert br.get_project(projectIdentifier=pid)["status"] == "archived", "GetProject is not archived"

    got = _refusal(
        lambda: br.list_inference_profiles(projectIdentifier=pid, typeEquals="SYSTEM_DEFINED")
    )
    assert got == ("ValidationException", _ARCHIVED_MESSAGE), (
        f"listing under the archived project gave {got!r}"
    )

    default_scope = _system_ids(br, projectIdentifier="default")
    assert default_scope, "the default scope lists no system-defined inference profile"
    assert scoped <= default_scope, (
        f"{len(scoped - default_scope)} profile(s) listed for the project are missing from default"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
