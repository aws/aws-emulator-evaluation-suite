"""question-set-draft-lists-and-delete-removes-it."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "question-set-draft-lists-and-delete-removes-it"
GROUP = "state"
SERVICES = ["elementalinference"]

_ID = re.compile(r"^[a-z0-9]{19}$")
_SHA = re.compile(r"^[a-f0-9]{64}$")

_YES_NO = [
    {"name": "weather_map", "question": "Is a weather map shown on screen?"},
    {"name": "presenter_seated", "question": "Is the presenter seated at a desk?"},
]
_PER_OPTION = [
    {
        "name": "ticker_topic",
        "question": "Does the ticker show this topic?",
        "options": [
            {"name": "traffic", "text": "Traffic"},
            {"name": "markets", "text": "Markets"},
        ],
    }
]
_CHOOSE_ONE = [
    {
        "name": "segment_kind",
        "question": "Which kind of segment is this?",
        "options": [
            {"name": "studio", "text": "Studio"},
            {"name": "field", "text": "Field report"},
            {"name": "advert", "text": "Advert"},
        ],
    }
]


def _poll(read, done, what, budget_s):
    """Re-read until ``done(value)`` holds; raise naming the last value when the budget ends."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not hold within {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _listed(ei):
    """Every question set summary across all ListQuestionSets pages, keyed by id."""
    out = {}
    for page in ei.get_paginator("list_question_sets").paginate():
        for summary in page["questionSets"]:
            out[summary["id"]] = summary
    return out


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, but the call succeeded and returned {result!r}")


def _delete_quietly(ei, qs_id):
    try:
        ei.delete_question_set(id=qs_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


@tags("axis:happy-path", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A new question set is a DRAFT that keeps its questions in order, lists by id and name, and
    after DeleteQuestionSet is gone from Get and List while a repeated delete is not found.

    Reference: https://docs.aws.amazon.com/elemental-inference/latest/userguide/custom-questions-create.html
    Reference: https://docs.aws.amazon.com/elemental-inference/latest/userguide/custom-questions-delete.html
    """
    ei = ctx.client("elementalinference")
    left = ctx.time_left()
    budget = max(30.0, min(120.0, (left or 240.0) / 4))
    name = ctx.unique_name("sim2real-behav-qs-")

    created = ei.create_question_set(
        name=name, yesNo=_YES_NO, yesNoPerOption=_PER_OPTION, chooseOne=_CHOOSE_ONE,
        tags={"sim2real": CHECK},
    )
    qs_id = created["id"]
    ctx.on_cleanup(lambda i=qs_id: _delete_quietly(ei, i))

    assert _ID.match(qs_id), f"question set id {qs_id!r} is not 19 lowercase alphanumerics"
    arn_shape = rf"^arn:aws[a-z-]*:elemental-inference:{re.escape(ctx.region)}:{ctx.account}:question-set/{qs_id}$"
    assert re.match(arn_shape, created["arn"]), f"create returned arn of unexpected shape {created['arn']!r}"
    assert created["name"] == name, f"create echoed name {created['name']!r}, expected the requested one"
    assert created["version"] == "DRAFT", f"a new question set describes version {created['version']!r}"
    assert "latestVersion" not in created, f"a new question set reports latestVersion {created.get('latestVersion')!r}"
    assert "description" not in created, f"DRAFT carries a description {created.get('description')!r}"
    assert created["references"] == [], f"a new question set is referenced by {created['references']!r}"
    assert _SHA.match(created["sha256"]), f"sha256 {created['sha256']!r} is not 64 lowercase hex"
    assert created["tags"] == {"sim2real": CHECK}, f"create echoed tags {created.get('tags')!r}"
    assert created["yesNo"] == _YES_NO, f"yesNo came back as {created.get('yesNo')!r}"
    assert created["yesNoPerOption"] == _PER_OPTION, f"yesNoPerOption came back as {created.get('yesNoPerOption')!r}"
    assert created["chooseOne"] == _CHOOSE_ONE, f"chooseOne came back as {created.get('chooseOne')!r}"

    got = ei.get_question_set(id=qs_id)
    for key in ("arn", "name", "sha256", "yesNo", "yesNoPerOption", "chooseOne", "references", "tags"):
        assert got.get(key) == created[key], f"GetQuestionSet {key} is {got.get(key)!r}, create said {created[key]!r}"
    assert got["version"] == "DRAFT", f"a versionless GetQuestionSet returned version {got['version']!r}"
    assert "latestVersion" not in got, f"an unpublished set reports latestVersion {got.get('latestVersion')!r}"

    listed = _poll(lambda: _listed(ei), lambda m: qs_id in m, "the new question set appearing in ListQuestionSets", budget)
    summary = listed[qs_id]
    assert summary["name"] == name and summary["arn"] == created["arn"], (
        f"ListQuestionSets summary {summary!r} does not match the created set's name and arn"
    )
    assert "latestVersion" not in summary, f"list summary of an unpublished set has latestVersion {summary!r}"
    for heavy in ("yesNo", "yesNoPerOption", "chooseOne"):
        assert heavy not in summary, f"ListQuestionSets summary carries the {heavy} questions: {summary!r}"

    deleted = ei.delete_question_set(id=qs_id)
    assert deleted["id"] == qs_id and deleted["arn"] == created["arn"], (
        f"DeleteQuestionSet returned id/arn {deleted.get('id')!r}/{deleted.get('arn')!r}, not the deleted set's"
    )

    gone = _refusal(lambda: ei.get_question_set(id=qs_id))
    assert gone == ("ResourceNotFoundException", "Resource not found"), (
        f"GetQuestionSet after delete gave {gone!r}"
    )
    _poll(lambda: _listed(ei), lambda m: qs_id not in m, "the deleted question set leaving ListQuestionSets", budget)
    again = _refusal(lambda: ei.delete_question_set(id=qs_id))
    assert again == ("ResourceNotFoundException", "Resource not found"), (
        f"a repeated DeleteQuestionSet gave {again!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
