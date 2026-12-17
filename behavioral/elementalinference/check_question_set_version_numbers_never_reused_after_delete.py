"""question-set-version-numbers-never-reused-after-delete."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "question-set-version-numbers-never-reused-after-delete"
GROUP = "versioning"
SERVICES = ["elementalinference"]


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


def _versions(ei, qs_id: str) -> list[str]:
    """Every version label ListQuestionSetVersions reports for ``qs_id``, across pages."""
    labels, token = [], None
    while True:
        kwargs = {"id": qs_id, "maxResults": 10}
        if token:
            kwargs["nextToken"] = token
        page = ei.list_question_set_versions(**kwargs)
        labels.extend(v["version"] for v in page["versions"])
        token = page.get("nextToken")
        if not token:
            return labels


def _question_names(resp) -> list[str]:
    return sorted(q["name"] for q in resp["yesNo"])


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A deleted question set version keeps its number: the next publish skips it, latestVersion stays,
    and publishing an unchanged DRAFT returns the latest version instead of a new one.
    """
    ei = ctx.client("elementalinference")
    name = ctx.unique_name("sim2real-behav-ei-qs-")

    created = ei.create_question_set(
        name=name,
        yesNo=[{"name": "goal", "question": "Is a goal scored in this scene?"}],
        tags={"sim2real": CHECK},
    )
    qs_id = created["id"]
    ctx.on_cleanup(
        _teardown(lambda: ei.delete_question_set(id=qs_id), "ResourceNotFoundException")
    )
    assert created["version"] == "DRAFT", f"a new question set read as version {created['version']!r}"

    v1 = ei.create_question_set_version(id=qs_id, description="Opening release")
    assert v1["version"] == "1", f"the first publish produced version {v1['version']!r}, expected '1'"

    ei.update_question_set(
        id=qs_id, yesNo=[{"name": "penalty", "question": "Is a penalty awarded?"}]
    )
    v2 = ei.create_question_set_version(id=qs_id, description="Penalty release")
    assert v2["version"] == "2", f"the second publish produced version {v2['version']!r}, expected '2'"

    ei.delete_question_set_version(id=qs_id, questionSetVersion="2")

    gone = _refusal(lambda: ei.get_question_set(id=qs_id, questionSetVersion="2"))
    assert gone == ("ResourceNotFoundException", "Resource not found"), (
        f"reading the deleted version 2 gave {gone!r}"
    )
    draft = ei.get_question_set(id=qs_id)
    assert draft["latestVersion"] == "2", (
        f"latestVersion moved to {draft['latestVersion']!r} after version 2 was deleted, expected '2'"
    )

    ei.update_question_set(
        id=qs_id, yesNo=[{"name": "corner", "question": "Is a corner kick taken?"}]
    )
    v3 = ei.create_question_set_version(id=qs_id, description="Corner release")
    assert v3["version"] == "3", (
        f"the publish after deleting version 2 produced {v3['version']!r}, expected '3' (no reuse)"
    )
    assert v3["latestVersion"] == "3", f"latestVersion after publishing 3 is {v3['latestVersion']!r}"

    again = ei.create_question_set_version(id=qs_id, description="Unchanged draft")
    assert again["version"] == "3", (
        f"publishing an unchanged DRAFT returned version {again['version']!r}, expected the latest '3'"
    )
    assert again["description"] == "Corner release", (
        f"the unchanged publish returned description {again.get('description')!r}, "
        "expected the existing version's 'Corner release'"
    )

    labels = _versions(ei, qs_id)
    assert sorted(labels) == ["1", "3", "DRAFT"], (
        f"ListQuestionSetVersions reported {sorted(labels)!r}, expected ['1', '3', 'DRAFT']"
    )

    first = ei.get_question_set(id=qs_id, questionSetVersion="1")
    assert _question_names(first) == ["goal"], (
        f"version 1 holds questions {_question_names(first)!r}, expected its original ['goal']"
    )
    third = ei.get_question_set(id=qs_id, questionSetVersion="3")
    assert _question_names(third) == ["corner"], (
        f"version 3 holds questions {_question_names(third)!r}, expected ['corner']"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
