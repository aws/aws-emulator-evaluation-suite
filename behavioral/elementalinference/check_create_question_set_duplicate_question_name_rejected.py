"""create-question-set-duplicate-question-name-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-question-set-duplicate-question-name-rejected"
GROUP = "validation"
SERVICES = ["elementalinference"]

_YES_NO = [{"name": "closing_titles", "question": "Are closing titles rolling?"}]


def _choose_one(question_name):
    return [{
        "name": question_name,
        "question": "Which part of the programme is this?",
        "options": [{"name": "opening", "text": "Opening"}, {"name": "closing", "text": "Closing"}],
    }]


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


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A question name shared by a yesNo and a chooseOne question in one set is refused; renaming
    the chooseOne question makes the same create succeed and both names are stored.

    Reference: https://docs.aws.amazon.com/elemental-inference/latest/userguide/custom-questions-types.html
    """
    ei = ctx.client("elementalinference")
    name = ctx.unique_name("sim2real-behav-qs-")
    tagged = {"sim2real": CHECK}

    clash = _refused_create(ctx, ei, name=name, yesNo=_YES_NO, chooseOne=_choose_one("closing_titles"), tags=tagged)
    expected = ("ValidationException", (
        "Question name closing_titles is used more than once. "
        "Question names must be unique within a question set."
    ))
    assert clash == expected, f"a duplicated question name gave {clash!r}, expected {expected!r}"

    made = ei.create_question_set(name=name, yesNo=_YES_NO, chooseOne=_choose_one("programme_part"), tags=tagged)
    ctx.on_cleanup(lambda i=made["id"]: _delete_quietly(ei, i))
    stored = ei.get_question_set(id=made["id"])
    names = [q["name"] for q in stored["yesNo"]] + [q["name"] for q in stored["chooseOne"]]
    assert names == ["closing_titles", "programme_part"], f"the renamed set stored question names {names!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
