"""question-priority-filter-without-profile-rejected."""
from __future__ import annotations

import re
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "question-priority-filter-without-profile-rejected"
GROUP = "profiles"
SERVICES = ["wellarchitected"]

LENS = "wellarchitected"
PROFILE_ARN = re.compile(r"^arn:aws[-a-z]*:wellarchitected:[a-z]{2}(-gov)?-[a-z]+-\d:\d{12}:profile/[a-z0-9]+$")
REFUSAL = ("ValidationException",
           "[Validation] Cannot set QuestionPriority if workload is not associated with a profile")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _prioritized(wa, workload_id: str) -> set[str]:
    """QuestionIds of every prioritized answer, across all pages."""
    found: set[str] = set()
    token = None
    for _ in range(40):
        kwargs = {"WorkloadId": workload_id, "LensAlias": LENS, "QuestionPriority": "PRIORITIZED",
                  "MaxResults": 50}
        if token:
            kwargs["NextToken"] = token
        page = wa.list_answers(**kwargs)
        found.update(a["QuestionId"] for a in page["AnswerSummaries"])
        token = page.get("NextToken")
        if not token:
            return found
    raise AssertionError("ListAnswers still returned NextToken after 40 pages")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListAnswers filtered by QuestionPriority is refused on a workload with no profile and
    answers again once a profile is re-attached.
    """
    wa = ctx.client("wellarchitected")
    selections = [
        {"QuestionId": q["QuestionId"], "SelectedChoiceIds": [q["QuestionChoices"][-1]["ChoiceId"]]}
        for q in wa.get_profile_template()["ProfileTemplate"]["TemplateQuestions"]
    ]
    profile_arn = wa.create_profile(
        ProfileName=ctx.unique_name("sim2real-behav-qpf-"),
        ProfileDescription="profile toggled on and off a workload",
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
        WorkloadName=ctx.unique_name("sim2real-behav-qpf-wl-"),
        Description="workload whose profile comes and goes",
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

    got = _refusal(lambda: _prioritized(wa, workload_id))
    assert got == REFUSAL, f"a never-profiled workload answered the priority filter with {got!r}"

    wa.associate_profiles(WorkloadId=workload_id, ProfileArns=[profile_arn])
    control = _prioritized(wa, workload_id)
    assert control, "with a profile attached the priority filter returned no answers"

    wa.disassociate_profiles(WorkloadId=workload_id, ProfileArns=[profile_arn])
    detached = wa.get_workload(WorkloadId=workload_id)["Workload"]
    assert "Profiles" not in detached or detached["Profiles"] == [], (
        f"workload still lists profiles after detaching: {detached.get('Profiles')!r}"
    )
    got = _refusal(lambda: _prioritized(wa, workload_id))
    assert got == REFUSAL, f"after detaching, the priority filter answered {got!r}"
    unfiltered = wa.list_answers(WorkloadId=workload_id, LensAlias=LENS, MaxResults=50)
    assert unfiltered["AnswerSummaries"], "the unfiltered listing returned no answers on the same workload"

    wa.associate_profiles(WorkloadId=workload_id, ProfileArns=[profile_arn])
    again = _prioritized(wa, workload_id)
    assert again == control, (
        f"re-attaching the same profile prioritized {len(again)} questions, {len(again ^ control)} "
        f"differing from the {len(control)} it prioritized before"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
