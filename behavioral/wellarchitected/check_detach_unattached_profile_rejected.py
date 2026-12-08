"""detach-unattached-profile-rejected."""
from __future__ import annotations

import re
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "detach-unattached-profile-rejected"
GROUP = "profiles"
SERVICES = ["wellarchitected"]

_TAG = {"sim2real": "detach-unattached-profile-rejected"}


def _refused(fn):
    """(code, message) of the refusal ``fn()`` meets; an accepted call fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"expected a refusal, but the call answered {answer!r}")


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


def _profile(ctx, wa, questions) -> str:
    """A profile answering every template question, deleted at the end."""
    arn = wa.create_profile(
        ProfileName=ctx.unique_name("sim2real-behav-wa-prof-"),
        ProfileDescription="Profile for a detach refusal check",
        ProfileQuestions=questions,
        ClientRequestToken=str(uuid.uuid4()),
        Tags=_TAG,
    )["ProfileArn"]
    ctx.on_cleanup(_teardown(
        lambda a=arn: wa.delete_profile(ProfileArn=a, ClientRequestToken=str(uuid.uuid4())),
        "ResourceNotFoundException",
    ))
    assert re.fullmatch(rf"arn:aws:wellarchitected:{ctx.region}:{ctx.account}:profile/[a-z0-9]+", arn), (
        f"CreateProfile returned a {len(arn)}-character ARN outside the profile form"
    )
    return arn


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Detaching a profile the workload does not hold is refused and leaves the attached
    profile in place; detaching the attached profile then succeeds.
    """
    wa = ctx.client("wellarchitected")
    questions = [
        {"QuestionId": q["QuestionId"],
         "SelectedChoiceIds": [c["ChoiceId"]
                               for c in q["QuestionChoices"][:max(1, q.get("MinSelectedChoices", 1))]]}
        for q in wa.get_profile_template()["ProfileTemplate"]["TemplateQuestions"]
    ]
    assert questions, "the profile template has no questions"
    attached = _profile(ctx, wa, questions)
    stranger = _profile(ctx, wa, questions)
    roles = {attached: "attached", stranger: "unattached"}

    wid = wa.create_workload(
        WorkloadName=ctx.unique_name("sim2real-behav-wa-wl-"),
        Description="Workload for a detach refusal check",
        Environment="PREPRODUCTION",
        Lenses=["wellarchitected"],
        AwsRegions=[ctx.region],
        ReviewOwner="Mary Major",
        ClientRequestToken=str(uuid.uuid4()),
        Tags=_TAG,
    )["WorkloadId"]
    ctx.on_cleanup(_teardown(
        lambda: wa.delete_workload(WorkloadId=wid, ClientRequestToken=str(uuid.uuid4())),
        "ResourceNotFoundException",
    ))

    def holding() -> list:
        profiles = wa.get_workload(WorkloadId=wid)["Workload"].get("Profiles", [])
        return [roles.get(p["ProfileArn"], "other") for p in profiles]

    wa.associate_profiles(WorkloadId=wid, ProfileArns=[attached])
    assert holding() == ["attached"], f"after attaching, the workload holds {holding()!r}"

    code, message = _refused(
        lambda: wa.disassociate_profiles(WorkloadId=wid, ProfileArns=[stranger])
    )
    assert code == "ValidationException", f"detaching an unattached profile gave {code!r}: {message!r}"
    assert wid in message, f"the refusal does not name the workload: {message!r}"
    assert message.replace(wid, "<workload-id>") == (
        "[Validation] Cannot disassociate profile which is not currently associated on workload <workload-id>."
    ), f"unexpected message {message!r}"
    assert holding() == ["attached"], f"after the refusal the workload holds {holding()!r}"

    wa.disassociate_profiles(WorkloadId=wid, ProfileArns=[attached])
    assert holding() == [], f"after detaching the attached profile the workload holds {holding()!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
