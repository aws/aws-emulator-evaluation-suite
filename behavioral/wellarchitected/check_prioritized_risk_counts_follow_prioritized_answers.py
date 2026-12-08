"""prioritized-risk-counts-follow-prioritized-answers."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "prioritized-risk-counts-follow-prioritized-answers"
GROUP = "profiles"
SERVICES = ["wellarchitected"]

LENS = "wellarchitected"
PROFILE_ARN = re.compile(r"^arn:aws[-a-z]*:wellarchitected:[a-z]{2}(-gov)?-[a-z]+-\d:\d{12}:profile/[a-z0-9]+$")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _questions(wa, workload_id: str, **filters) -> list[str]:
    """QuestionIds ListAnswers returns for the lens across every page."""
    found: list[str] = []
    token = None
    for _ in range(40):
        kwargs = {"WorkloadId": workload_id, "LensAlias": LENS, "MaxResults": 50, **filters}
        if token:
            kwargs["NextToken"] = token
        page = wa.list_answers(**kwargs)
        found.extend(a["QuestionId"] for a in page["AnswerSummaries"])
        token = page.get("NextToken")
        if not token:
            return found
    raise AssertionError("ListAnswers still returned NextToken after 40 pages")


def _counts_until(ctx, wa, workload_id: str, want_prio: dict, want_all: dict) -> dict:
    """GetWorkload, re-read until both risk-count maps equal the expected ones."""
    deadline = time.monotonic() + max(20.0, min(90.0, ctx.time_left() - 60))
    while True:
        wl = wa.get_workload(WorkloadId=workload_id)["Workload"]
        if wl.get("PrioritizedRiskCounts") == want_prio and wl.get("RiskCounts") == want_all:
            return wl
        if time.monotonic() > deadline:
            raise AssertionError(
                f"risk counts never reached prioritized={want_prio!r} all={want_all!r}; last "
                f"prioritized={wl.get('PrioritizedRiskCounts')!r} all={wl.get('RiskCounts')!r}"
            )
        time.sleep(2)


def _zero(**counts: int) -> dict:
    base = {"UNANSWERED": 0, "HIGH": 0, "MEDIUM": 0, "NONE": 0, "NOT_APPLICABLE": 0}
    base.update(counts)
    return base


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """With a profile attached, prioritized risk counts total exactly the prioritized questions,
    and marking one of them not applicable moves both count maps while a non-prioritized one moves
    only the overall map.
    """
    wa = ctx.client("wellarchitected")
    template = wa.get_profile_template()["ProfileTemplate"]["TemplateQuestions"]
    assert template, "GetProfileTemplate returned no questions"
    selections = [
        {"QuestionId": q["QuestionId"], "SelectedChoiceIds": [q["QuestionChoices"][0]["ChoiceId"]]}
        for q in template
    ]

    profile_arn = wa.create_profile(
        ProfileName=ctx.unique_name("sim2real-behav-prio-"),
        ProfileDescription="business context for prioritizing",
        ProfileQuestions=selections,
        ClientRequestToken=str(uuid.uuid4()),
        Tags={"sim2real": CHECK},
    )["ProfileArn"]
    ctx.on_cleanup(_teardown(
        lambda a=profile_arn: wa.delete_profile(ProfileArn=a, ClientRequestToken=str(uuid.uuid4())),
        "ResourceNotFoundException",
    ))
    assert PROFILE_ARN.match(profile_arn), f"CreateProfile returned ProfileArn {profile_arn!r}"

    workload_id = wa.create_workload(
        WorkloadName=ctx.unique_name("sim2real-behav-prio-wl-"),
        Description="workload reviewed with a profile",
        Environment="PREPRODUCTION",
        Lenses=[LENS],
        AwsRegions=[ctx.region],
        ReviewOwner="owner@example.com",
        ClientRequestToken=str(uuid.uuid4()),
        Tags={"sim2real": CHECK},
    )["WorkloadId"]
    ctx.on_cleanup(_teardown(
        lambda w=workload_id: wa.delete_workload(WorkloadId=w, ClientRequestToken=str(uuid.uuid4())),
        "ResourceNotFoundException",
    ))
    assert re.fullmatch(r"[0-9a-f]{32}", workload_id), f"CreateWorkload returned WorkloadId {workload_id!r}"

    every = _questions(wa, workload_id)
    assert len(every) == len(set(every)) and every, f"ListAnswers listed {len(every)} questions, some twice"

    wa.associate_profiles(WorkloadId=workload_id, ProfileArns=[profile_arn])
    prioritized = _questions(wa, workload_id, QuestionPriority="PRIORITIZED")
    assert prioritized and set(prioritized) < set(every), (
        f"{len(prioritized)} prioritized questions, {len(set(prioritized) - set(every))} not in the "
        f"lens's {len(every)}; expected a non-empty proper subset"
    )
    unfiltered = _questions(wa, workload_id, QuestionPriority="NONE")
    assert sorted(unfiltered) == sorted(every), (
        f"QuestionPriority=NONE listed {len(unfiltered)} questions, expected all {len(every)}"
    )
    _counts_until(ctx, wa, workload_id, _zero(UNANSWERED=len(prioritized)), _zero(UNANSWERED=len(every)))

    hot = sorted(prioritized)[0]
    cold = sorted(set(every) - set(prioritized))[0]
    wa.update_answer(WorkloadId=workload_id, LensAlias=LENS, QuestionId=hot, IsApplicable=False)
    _counts_until(
        ctx, wa, workload_id,
        _zero(UNANSWERED=len(prioritized) - 1, NOT_APPLICABLE=1),
        _zero(UNANSWERED=len(every) - 1, NOT_APPLICABLE=1),
    )
    wa.update_answer(WorkloadId=workload_id, LensAlias=LENS, QuestionId=cold, IsApplicable=False)
    _counts_until(
        ctx, wa, workload_id,
        _zero(UNANSWERED=len(prioritized) - 1, NOT_APPLICABLE=1),
        _zero(UNANSWERED=len(every) - 2, NOT_APPLICABLE=2),
    )

    wa.disassociate_profiles(WorkloadId=workload_id, ProfileArns=[profile_arn])
    _counts_until(ctx, wa, workload_id, None, _zero(UNANSWERED=len(every) - 2, NOT_APPLICABLE=2))


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
