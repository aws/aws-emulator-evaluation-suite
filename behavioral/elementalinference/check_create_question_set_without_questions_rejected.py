"""create-question-set-without-questions-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-question-set-without-questions-rejected"
GROUP = "validation"
SERVICES = ["elementalinference"]

_ONE_QUESTION = [{"name": "crowd_visible", "question": "Is a crowd visible in the shot?"}]


def _delete_quietly(ei, qs_id):
    try:
        ei.delete_question_set(id=qs_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _refused_create(ctx, ei, **request):
    """(code, message) CreateQuestionSet is refused with; a set it creates anyway is cleaned up
    and the unexpected success raises."""
    try:
        made = ei.create_question_set(**request)
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    ctx.on_cleanup(lambda i=made["id"]: _delete_quietly(ei, i))
    raise AssertionError(f"expected CreateQuestionSet to be refused, but it created {made!r}")


def _ids_named(ei, name):
    return [s["id"] for page in ei.get_paginator("list_question_sets").paginate()
            for s in page["questionSets"] if s["name"] == name]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateQuestionSet with no question in any of its three lists is refused and stores nothing;
    the same name with one yesNo question is then accepted.

    Reference: https://docs.aws.amazon.com/elemental-inference/latest/userguide/custom-questions-create.html
    """
    ei = ctx.client("elementalinference")
    left = ctx.time_left()
    budget = max(30.0, min(90.0, (left or 240.0) / 4))
    name = ctx.unique_name("sim2real-behav-qs-")
    tagged = {"sim2real": CHECK}

    empty = _refused_create(ctx, ei, name=name, tags=tagged)
    expected = ("ValidationException", "A question set must have at least one question.")
    assert empty == expected, f"a create with no lists gave {empty!r}, expected {expected!r}"

    empty_lists = _refused_create(ctx, ei, name=name, yesNo=[], yesNoPerOption=[], chooseOne=[], tags=tagged)
    assert empty_lists == expected, f"a create with three empty lists gave {empty_lists!r}, expected {expected!r}"

    stray = _ids_named(ei, name)
    assert stray == [], f"the refused creates left question set(s) named like the request: {len(stray)}"

    made = ei.create_question_set(name=name, yesNo=_ONE_QUESTION, tags=tagged)
    ctx.on_cleanup(lambda i=made["id"]: _delete_quietly(ei, i))
    assert made["name"] == name and made["yesNo"] == _ONE_QUESTION, (
        f"the one-question control create returned {made!r}"
    )
    assert "chooseOne" not in made and "yesNoPerOption" not in made, (
        f"lists the request omitted came back in the response: {sorted(made)!r}"
    )

    deadline = time.monotonic() + budget
    while True:
        under_name = _ids_named(ei, name)
        if under_name == [made["id"]]:
            break
        if time.monotonic() > deadline:
            raise AssertionError(
                f"ListQuestionSets showed {len(under_name)} set(s) under the name, not just the control, "
                f"after {budget:.0f}s"
            )
        time.sleep(2)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
