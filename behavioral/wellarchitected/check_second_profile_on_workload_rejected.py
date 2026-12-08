"""second-profile-on-workload-rejected."""
from __future__ import annotations

import re
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "second-profile-on-workload-rejected"
GROUP = "profiles"
SERVICES = ["wellarchitected"]

_TAG = {"sim2real": "second-profile-on-workload-rejected"}


def _refusal(fn):
    """(code, message) of the ClientError ``fn()`` raises; a success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"the call was accepted, answering {result!r}")


def _teardown(undo, *not_found: str):
    """Run ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _answers(wa) -> list:
    """One answer per template question, picking as many leading choices as it requires."""
    questions = wa.get_profile_template()["ProfileTemplate"]["TemplateQuestions"]
    assert questions, "the profile template lists no questions"
    picked = []
    for q in questions:
        need = max(1, q.get("MinSelectedChoices", 1))
        picked.append({
            "QuestionId": q["QuestionId"],
            "SelectedChoiceIds": [c["ChoiceId"] for c in q["QuestionChoices"][:need]],
        })
    return picked


def _new_profile(ctx, wa, answers) -> str:
    arn = wa.create_profile(
        ProfileName=ctx.unique_name("sim2real-behav-wa-prof-"),
        ProfileDescription="Business context for a profile limit check",
        ProfileQuestions=answers,
        ClientRequestToken=str(uuid.uuid4()),
        Tags=_TAG,
    )["ProfileArn"]
    ctx.on_cleanup(_teardown(
        lambda a=arn: wa.delete_profile(ProfileArn=a, ClientRequestToken=str(uuid.uuid4())),
        "ResourceNotFoundException",
    ))
    assert re.fullmatch(rf"arn:aws:wellarchitected:{ctx.region}:{ctx.account}:profile/[a-z0-9]+", arn), (
        f"CreateProfile returned an ARN of {len(arn)} characters outside the documented profile form"
    )
    return arn


def _attached(wa, workload_id, names: dict) -> list:
    """The workload's profiles, each named by the role the check gave it (or 'other')."""
    held = wa.get_workload(WorkloadId=workload_id)["Workload"].get("Profiles", [])
    return [names.get(p["ProfileArn"], "other") for p in held]


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A workload holds at most one profile: attaching a second is refused and leaves the first
    attached, and the same second profile attaches once the first is detached.
    """
    wa = ctx.client("wellarchitected")
    answers = _answers(wa)
    first = _new_profile(ctx, wa, answers)
    second = _new_profile(ctx, wa, answers)
    names = {first: "first", second: "second"}

    workload_id = wa.create_workload(
        WorkloadName=ctx.unique_name("sim2real-behav-wa-wl-"),
        Description="Workload for a profile limit check",
        Environment="PREPRODUCTION",
        Lenses=["wellarchitected"],
        AwsRegions=[ctx.region],
        ReviewOwner="Jane Doe",
        ClientRequestToken=str(uuid.uuid4()),
        Tags=_TAG,
    )["WorkloadId"]
    ctx.on_cleanup(_teardown(
        lambda: wa.delete_workload(WorkloadId=workload_id, ClientRequestToken=str(uuid.uuid4())),
        "ResourceNotFoundException",
    ))

    wa.associate_profiles(WorkloadId=workload_id, ProfileArns=[first])
    held = _attached(wa, workload_id, names)
    assert held == ["first"], f"after attaching the first profile the workload holds {held!r}"

    code, message = _refusal(
        lambda: wa.associate_profiles(WorkloadId=workload_id, ProfileArns=[second])
    )
    assert code == "ValidationException", f"attaching a second profile gave {code!r}: {message!r}"
    assert message == (
        "[Validation] Cannot associate profile to a workload that already has an associated profile"
    ), f"unexpected message {message!r}"

    held = _attached(wa, workload_id, names)
    assert held == ["first"], f"after the refusal the workload holds {held!r}, not ['first']"

    wa.disassociate_profiles(WorkloadId=workload_id, ProfileArns=[first])
    held = _attached(wa, workload_id, names)
    assert held == [], f"after detaching the first profile the workload holds {held!r}"

    wa.associate_profiles(WorkloadId=workload_id, ProfileArns=[second])
    held = _attached(wa, workload_id, names)
    assert held == ["second"], f"attaching the second profile left the workload holding {held!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
