"""create-question-set-version-stale-sha256-rejected."""
from __future__ import annotations

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-question-set-version-stale-sha256-rejected"
GROUP = "versioning"
SERVICES = ["elementalinference"]

_STALE = (
    "The question set's DRAFT has changed since you read it, so its sha256 no longer matches. "
    "Get the question set and try again."
)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _published(ei, qs_id: str) -> list[str]:
    """The published version labels of ``qs_id`` (DRAFT excluded), across pages."""
    labels, token = [], None
    while True:
        kwargs = {"id": qs_id, "maxResults": 10}
        if token:
            kwargs["nextToken"] = token
        page = ei.list_question_set_versions(**kwargs)
        labels.extend(v["version"] for v in page["versions"] if v["version"] != "DRAFT")
        token = page.get("nextToken")
        if not token:
            return labels


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Publishing with the sha256 of a DRAFT that has since changed is refused and creates no version;
    the current DRAFT's sha256 publishes it.
    """
    ei = ctx.client("elementalinference")
    # ConflictException is modeled retryable; one send is enough to read the refusal.
    once = ctx.client("elementalinference", config=Config(retries={"total_max_attempts": 1}))
    name = ctx.unique_name("sim2real-behav-ei-qs-")

    created = ei.create_question_set(
        name=name,
        chooseOne=[{
            "name": "venue",
            "question": "Where does the scene take place?",
            "options": [{"name": "studio", "text": "Studio"}, {"name": "stadium", "text": "Stadium"}],
        }],
        tags={"sim2real": CHECK},
    )
    qs_id = created["id"]
    ctx.on_cleanup(
        _teardown(lambda: ei.delete_question_set(id=qs_id), "ResourceNotFoundException")
    )
    read_hash = ei.get_question_set(id=qs_id)["sha256"]
    assert read_hash == created["sha256"], "GetQuestionSet and CreateQuestionSet disagree on the DRAFT sha256"

    updated = ei.update_question_set(
        id=qs_id, yesNo=[{"name": "replay", "question": "Is this an action replay?"}]
    )
    fresh_hash = updated["sha256"]
    assert fresh_hash != read_hash, "adding a question left the DRAFT sha256 unchanged"

    got = _refusal(lambda: once.create_question_set_version(id=qs_id, sha256=read_hash))
    assert got == ("ConflictException", _STALE), f"publishing with the superseded sha256 gave {got!r}"

    assert _published(ei, qs_id) == [], (
        f"the refused publish left versions {_published(ei, qs_id)!r}, expected none"
    )
    draft = ei.get_question_set(id=qs_id)
    assert draft["sha256"] == fresh_hash, "the refused publish changed the DRAFT sha256"
    assert [q["name"] for q in draft["yesNo"]] == ["replay"], (
        f"DRAFT yesNo after the refusal is {draft['yesNo']!r}, expected the updated 'replay' question"
    )

    v1 = ei.create_question_set_version(id=qs_id, sha256=fresh_hash)
    assert v1["version"] == "1", f"publishing with the current sha256 produced {v1['version']!r}"
    assert v1["sha256"] == fresh_hash, "the published version's sha256 differs from the DRAFT it came from"
    assert _published(ei, qs_id) == ["1"], f"versions after the publish: {_published(ei, qs_id)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
