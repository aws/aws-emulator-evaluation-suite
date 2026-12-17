"""get-project-resolves-id-and-arn-alike."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-project-resolves-id-and-arn-alike"
GROUP = "projects"
SERVICES = ["bedrock"]

_FIELDS = ("id", "arn", "name", "status", "dataRetention", "createdAt")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the named not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn):
    """(code, message) of the error ``fn()`` raises; a success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, got a success: {result!r}")


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """GetProject answers the same project for its id and its ARN, keeps answering after archive
    with status archived and an archivedAt no earlier than createdAt, and refuses an unknown id.
    """
    br = ctx.client("bedrock")
    name = ctx.unique_name("sim2real-behav-bedrock-")
    made = br.create_project(name=name, tags=[{"key": "sim2real", "value": CHECK}])
    pid, arn = made["id"], made["arn"]
    ctx.on_cleanup(_teardown(lambda p=pid: br.archive_project(projectIdentifier=p),
                             "ResourceNotFoundException"))

    by_id = br.get_project(projectIdentifier=pid)
    by_arn = br.get_project(projectIdentifier=arn)
    for key in _FIELDS:
        assert by_id[key] == by_arn[key], (
            f"{key} read by id is {by_id[key]!r} but read by ARN is {by_arn[key]!r}"
        )
    assert by_id["name"] == name, f"GetProject name {by_id['name']!r}, expected {name!r}"
    assert by_id["status"] == "active", f"status before archive {by_id['status']!r}"

    unknown = "proj_" + ctx.unique_name("absent").replace("-", "")[-20:]
    code, msg = _refusal(lambda: br.get_project(projectIdentifier=unknown))
    assert (code, msg) == ("ResourceNotFoundException", "The requested project was not found."), (
        f"reading a project id never created gave {code!r}: {msg!r}"
    )

    br.archive_project(projectIdentifier=pid)
    after = br.get_project(projectIdentifier=arn)
    assert after["status"] == "archived", f"status after archive {after['status']!r}, expected 'archived'"
    assert "archivedAt" in after, f"an archived project carried no archivedAt: {sorted(after)!r}"
    assert after["archivedAt"] >= after["createdAt"], (
        f"archivedAt {after['archivedAt']!r} precedes createdAt {after['createdAt']!r}"
    )
    for key in ("id", "arn", "name", "dataRetention", "createdAt"):
        assert after[key] == by_id[key], f"archiving changed {key} from {by_id[key]!r} to {after[key]!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
