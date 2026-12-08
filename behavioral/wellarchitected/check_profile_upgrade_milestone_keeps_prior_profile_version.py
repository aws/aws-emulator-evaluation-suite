"""profile-upgrade-milestone-keeps-prior-profile-version."""
from __future__ import annotations

import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "profile-upgrade-milestone-keeps-prior-profile-version"
GROUP = "profiles"
SERVICES = ["wellarchitected"]


def _teardown(undo, *gone_codes):
    """Run undo(); only the resource's own not-found codes count as already deleted."""

    def _run():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return _run


def _answers(template, pick):
    """One ProfileQuestions entry per template question, choosing pick(question)."""
    return [
        {"QuestionId": q["QuestionId"], "SelectedChoiceIds": pick(q)}
        for q in template["TemplateQuestions"]
    ]


def _workload_profile(wa, wid):
    profiles = wa.get_workload(WorkloadId=wid)["Workload"].get("Profiles")
    assert profiles is not None and len(profiles) == 1, (
        f"the workload should carry exactly its one profile, got {profiles!r}"
    )
    return profiles[0]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A workload stays on the profile version it was created with until the version is upgraded on
    it; the upgrade's milestone keeps the workload as it was, on the earlier version and priorities.
    """
    wa = ctx.client("wellarchitected")
    template = wa.get_profile_template()["ProfileTemplate"]
    questions = template["TemplateQuestions"]
    assert questions, f"the profile template has no questions: {template!r}"
    changeable = next((q for q in questions if len(q["QuestionChoices"]) >= 2), None)
    assert changeable is not None, f"no template question offers a second choice: {questions!r}"

    first = _answers(template, lambda q: [q["QuestionChoices"][0]["ChoiceId"]])
    profile_name = ctx.unique_name("sim2real-behav-waupg-")
    created = wa.create_profile(
        ProfileName=profile_name,
        ProfileDescription="profile before its answers change",
        ProfileQuestions=first,
        ClientRequestToken=str(uuid.uuid4()),
        Tags={"sim2real": CHECK},
    )
    arn = created["ProfileArn"]
    ctx.on_cleanup(_teardown(
        lambda a=arn: wa.delete_profile(ProfileArn=a, ClientRequestToken=str(uuid.uuid4())),
        "ResourceNotFoundException",
    ))
    assert arn.startswith(f"arn:aws:wellarchitected:{ctx.region}:{ctx.account}:profile/"), (
        f"CreateProfile returned an ARN of an unexpected shape: {arn!r}"
    )
    v1 = created["ProfileVersion"]

    wid = wa.create_workload(
        WorkloadName=ctx.unique_name("sim2real-behav-waupgwl-"),
        Description="workload created on a profile",
        Environment="PREPRODUCTION",
        ReviewOwner="Jane Doe",
        Lenses=["wellarchitected"],
        AwsRegions=[ctx.region],
        ProfileArns=[arn],
        ClientRequestToken=str(uuid.uuid4()),
        Tags={"sim2real": CHECK},
    )["WorkloadId"]
    ctx.on_cleanup(_teardown(
        lambda w=wid: wa.delete_workload(WorkloadId=w, ClientRequestToken=str(uuid.uuid4())),
        "ResourceNotFoundException",
    ))
    on_v1 = _workload_profile(wa, wid)
    assert (on_v1["ProfileArn"], on_v1["ProfileVersion"]) == (arn, v1), (
        f"the new workload should be on the profile's version {v1!r}, got {on_v1!r}"
    )
    before = wa.get_workload(WorkloadId=wid)["Workload"]["PrioritizedRiskCounts"]

    second = _answers(template, lambda q: [q["QuestionChoices"][0]["ChoiceId"]])
    for entry in second:
        if entry["QuestionId"] == changeable["QuestionId"]:
            entry["SelectedChoiceIds"] = [changeable["QuestionChoices"][1]["ChoiceId"]]
    v2 = wa.update_profile(ProfileArn=arn, ProfileQuestions=second)["Profile"]["ProfileVersion"]
    assert v2 != v1, f"changing an answer left the profile on version {v1!r}"
    current = wa.get_profile(ProfileArn=arn)["Profile"]["ProfileVersion"]
    assert current == v2, f"GetProfile reports version {current!r}, UpdateProfile returned {v2!r}"

    still = _workload_profile(wa, wid)
    assert still["ProfileVersion"] == v1, (
        f"the workload moved to {still['ProfileVersion']!r} without an upgrade; it was on {v1!r}"
    )

    milestone = ctx.unique_name("sim2real-behav-waupgms-")
    wa.upgrade_profile_version(
        WorkloadId=wid, ProfileArn=arn, MilestoneName=milestone,
        ClientRequestToken=str(uuid.uuid4()),
    )
    upgraded = _workload_profile(wa, wid)
    assert upgraded["ProfileVersion"] == v2, (
        f"after the upgrade the workload is on {upgraded['ProfileVersion']!r}, expected {v2!r}"
    )

    summaries = wa.list_milestones(WorkloadId=wid)["MilestoneSummaries"]
    names = [m["MilestoneName"] for m in summaries]
    assert names == [milestone], f"the upgrade should record one milestone {milestone!r}: {names!r}"
    recorded = wa.get_milestone(WorkloadId=wid, MilestoneNumber=summaries[0]["MilestoneNumber"])
    frozen = recorded["Milestone"]["Workload"]
    frozen_profiles = [(p["ProfileArn"], p["ProfileVersion"]) for p in frozen.get("Profiles", [])]
    assert frozen_profiles == [(arn, v1)], (
        f"the milestone should hold the workload on version {v1!r}, got {frozen_profiles!r}"
    )
    assert frozen["PrioritizedRiskCounts"] == before, (
        f"the milestone's prioritized risk counts {frozen['PrioritizedRiskCounts']!r} differ from "
        f"the workload's before the upgrade {before!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
