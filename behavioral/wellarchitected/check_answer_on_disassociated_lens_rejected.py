"""answer-on-disassociated-lens-rejected."""
from __future__ import annotations

import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "answer-on-disassociated-lens-rejected"
GROUP = "lens-association"
SERVICES = ["wellarchitected"]

_LENS = "serverless"
_MISSING_REVIEW = (
    "[Validation] No lens review for lens alias serverless was found in workload <workload>."
)


def _refusal(fn, wid):
    """(code, message with the workload id written as <workload>, field names) of the refusal."""
    try:
        result = fn()
    except ClientError as exc:
        body = exc.response
        fields = [f.get("Name") for f in body.get("Fields", [])]
        return body["Error"]["Code"], body["Error"]["Message"].replace(wid, "<workload>"), fields
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _associate(ctx, wa, wid):
    """AssociateLenses, waiting out the ConflictException a workload answers while a lens change
    on it is still settling; bounded by attempts and by the check's remaining time."""
    delay = 1.0
    for attempt in range(8):
        try:
            return wa.associate_lenses(WorkloadId=wid, LensAliases=[_LENS])
        except ClientError as exc:
            busy = exc.response["Error"]["Code"] == "ConflictException"
            if not busy or attempt == 7 or ctx.time_left() < delay + 10:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 8.0)


def _reviewed_lenses(wa, wid):
    aliases, token = [], None
    while True:
        kw = {"WorkloadId": wid, **({"NextToken": token} if token else {})}
        page = wa.list_lens_reviews(**kw)
        aliases.extend(s["LensAlias"] for s in page["LensReviewSummaries"])
        token = page.get("NextToken")
        if not token:
            return aliases


def _first_question(wa, wid):
    """The first question the lens review lists, and one of its choices other than 'None of these'."""
    page = wa.list_answers(WorkloadId=wid, LensAlias=_LENS, MaxResults=1)
    assert page["AnswerSummaries"], f"the {_LENS} lens review lists no questions: {page!r}"
    qid = page["AnswerSummaries"][0]["QuestionId"]
    choices = wa.get_answer(WorkloadId=wid, LensAlias=_LENS, QuestionId=qid)["Answer"]["Choices"]
    picks = [c["ChoiceId"] for c in choices if not c["ChoiceId"].endswith("_no")]
    assert picks, f"question {qid!r} offers no choice but 'None of these': {choices!r}"
    return qid, picks[0]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """Once a lens is disassociated, answering or reading its questions is refused as a missing
    lens review; re-associating it restores the earlier answer and accepts the identical update.
    """
    wa = ctx.client("wellarchitected")
    wid = wa.create_workload(
        WorkloadName=ctx.unique_name("sim2real-behav-wa-assoc-"),
        Description="workload whose second lens comes and goes",
        Environment="PREPRODUCTION",
        ReviewOwner="owner@example.com",
        Lenses=["wellarchitected"],
        AwsRegions=[ctx.region],
        ClientRequestToken=str(uuid.uuid4()),
        Tags={"sim2real": CHECK},
    )["WorkloadId"]
    ctx.on_cleanup(
        lambda: wa.delete_workload(WorkloadId=wid, ClientRequestToken=str(uuid.uuid4()))
    )

    _associate(ctx, wa, wid)
    qid, choice = _first_question(wa, wid)

    def answer():
        return wa.update_answer(
            WorkloadId=wid, LensAlias=_LENS, QuestionId=qid, SelectedChoices=[choice],
        )

    accepted = answer()["Answer"]
    assert accepted["SelectedChoices"] == [choice], (
        f"the associated lens recorded {accepted['SelectedChoices']!r}, expected [{choice!r}]"
    )

    wa.disassociate_lenses(WorkloadId=wid, LensAliases=[_LENS])
    reviewed = _reviewed_lenses(wa, wid)
    assert _LENS not in reviewed, f"the disassociated lens is still reviewed: {reviewed!r}"

    want = ("ValidationException", _MISSING_REVIEW, ["LensAlias"])
    got = _refusal(answer, wid)
    assert got == want, f"answering a disassociated lens gave {got!r}, expected {want!r}"
    got = _refusal(lambda: wa.get_answer(WorkloadId=wid, LensAlias=_LENS, QuestionId=qid), wid)
    assert got == want, f"reading a disassociated lens's answer gave {got!r}, expected {want!r}"

    _associate(ctx, wa, wid)
    restored = wa.get_answer(WorkloadId=wid, LensAlias=_LENS, QuestionId=qid)["Answer"]
    assert restored["SelectedChoices"] == [choice], (
        f"re-associating the lens reads {restored['SelectedChoices']!r}; expected the answer "
        f"recorded before disassociation, [{choice!r}]"
    )
    again = answer()["Answer"]
    assert again["SelectedChoices"] == [choice], (
        f"the identical answer after re-association recorded {again['SelectedChoices']!r}"
    )
    read = wa.get_answer(WorkloadId=wid, LensAlias=_LENS, QuestionId=qid)["Answer"]
    assert read["SelectedChoices"] == [choice], (
        f"GetAnswer after re-association reads {read['SelectedChoices']!r}, expected [{choice!r}]"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
