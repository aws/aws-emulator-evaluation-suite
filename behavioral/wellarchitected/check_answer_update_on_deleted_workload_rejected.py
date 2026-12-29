"""answer-update-on-deleted-workload-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'answer-update-on-deleted-workload-rejected'
GROUP = 'workload-answers'
SERVICES = ['wellarchitected']

_LENS = "wellarchitected"
_WORKLOAD_ID = re.compile(r"[0-9a-f]{32}")


def _refusal(fn) -> dict:
    """The error ``fn`` raises, with its modeled members. An unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _new_workload(ctx, wa, label: str) -> str:
    name = ctx.unique_name(f"sim2real-wa-gone-{label}-")
    wid = wa.create_workload(
        WorkloadName=name,
        Description=f"Workload {label} for answers after deletion",
        Environment="PREPRODUCTION",
        Lenses=[_LENS],
        AwsRegions=[ctx.region],
        ReviewOwner="reviewer@example.org",
        Tags={"sim2real": CHECK},
    )["WorkloadId"]
    ctx.on_cleanup(_teardown(lambda w=wid: wa.delete_workload(WorkloadId=w),
                             "ResourceNotFoundException"))
    assert isinstance(wid, str) and _WORKLOAD_ID.fullmatch(wid), (
        f"CreateWorkload returned a WorkloadId that is not 32 hex digits: {wid!r}"
    )
    return wid


def _wait_gone(ctx, wa, wid: str) -> None:
    """Poll GetWorkload until the deleted workload reads as not found."""
    left = ctx.time_left()
    cap = 60.0 if left is None else max(5.0, min(60.0, left - 60.0))
    deadline = time.monotonic() + cap
    while True:
        try:
            wa.get_workload(WorkloadId=wid)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"the deleted workload still read back after {cap:.0f}s")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """Once a workload is deleted its answers can no longer be recorded or read: UpdateAnswer and
    GetAnswer are refused with ResourceNotFoundException naming that workload, while the same
    answer on a live sibling workload is still accepted and read back.

    Reference: https://docs.aws.amazon.com/wellarchitected/latest/userguide/workloads-delete.html
    Reference: https://docs.aws.amazon.com/wellarchitected/latest/APIReference/API_UpdateAnswer.html
    """
    wa = ctx.client("wellarchitected")
    doomed = _new_workload(ctx, wa, "a")
    sibling = _new_workload(ctx, wa, "b")

    summaries = wa.list_answers(WorkloadId=doomed, LensAlias=_LENS)["AnswerSummaries"]
    assert summaries, "a new workload's lens review listed no questions"
    question = summaries[0]["QuestionId"]
    assert isinstance(question, str) and question, f"ListAnswers gave a QuestionId {question!r}"
    choices = [c["ChoiceId"] for c in summaries[0]["Choices"]]
    assert choices, f"question {question!r} listed no choices"
    choice = choices[0]
    assert isinstance(choice, str) and choice, f"question {question!r} gave a ChoiceId {choice!r}"

    before = wa.update_answer(WorkloadId=doomed, LensAlias=_LENS, QuestionId=question,
                              SelectedChoices=[choice], Notes="recorded before deletion")
    assert before["Answer"]["SelectedChoices"] == [choice], (
        f"the live workload's answer recorded {before['Answer']['SelectedChoices']!r}, "
        f"expected [{choice!r}]"
    )

    wa.delete_workload(WorkloadId=doomed)
    _wait_gone(ctx, wa, doomed)
    expected_msg = (
        f"[ResourceNotFound] No workload with ID {doomed} was found in account {ctx.account}."
    )

    upd = _refusal(lambda: wa.update_answer(
        WorkloadId=doomed, LensAlias=_LENS, QuestionId=question,
        SelectedChoices=[choice], Notes="recorded after deletion"))
    assert upd["Error"]["Code"] == "ResourceNotFoundException", (
        f"UpdateAnswer on the deleted workload gave {upd['Error']['Code']!r}"
    )
    assert upd["Error"]["Message"] == expected_msg, (
        f"UpdateAnswer refusal message was {upd['Error']['Message']!r}, expected {expected_msg!r}"
    )
    assert upd.get("ResourceType") == "WORKLOAD", (
        f"UpdateAnswer refusal ResourceType was {upd.get('ResourceType')!r}, expected 'WORKLOAD'"
    )
    assert upd.get("ResourceId") == doomed, (
        "UpdateAnswer refusal ResourceId did not name the deleted workload "
        f"(shape {type(upd.get('ResourceId')).__name__})"
    )

    got = _refusal(lambda: wa.get_answer(WorkloadId=doomed, LensAlias=_LENS, QuestionId=question))
    assert got["Error"]["Code"] == "ResourceNotFoundException", (
        f"GetAnswer on the deleted workload gave {got['Error']['Code']!r}"
    )
    assert got["Error"]["Message"] == expected_msg, (
        f"GetAnswer refusal message was {got['Error']['Message']!r}, expected {expected_msg!r}"
    )

    twin = wa.update_answer(WorkloadId=sibling, LensAlias=_LENS, QuestionId=question,
                            SelectedChoices=[choice], Notes="recorded after deletion")
    assert twin["WorkloadId"] == sibling, "UpdateAnswer on the live sibling named another workload"
    read = wa.get_answer(WorkloadId=sibling, LensAlias=_LENS, QuestionId=question)["Answer"]
    assert read["SelectedChoices"] == [choice], (
        f"the sibling's answer read back {read['SelectedChoices']!r}, expected [{choice!r}]"
    )
    assert read.get("Notes") == "recorded after deletion", (
        f"the sibling's notes read back {read.get('Notes')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
