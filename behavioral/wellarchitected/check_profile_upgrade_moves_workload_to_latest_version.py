"""profile-upgrade-moves-workload-to-latest-version."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'profile-upgrade-moves-workload-to-latest-version'
GROUP = 'profiles'
SERVICES = ['wellarchitected']

_TAGS = {"sim2real": "profile-version-upgrade"}
_PROFILE_ARN = re.compile(r"^arn:aws[-a-z]*:wellarchitected:[a-z0-9-]+:\d{12}:profile/[a-z0-9]+$")
_VERSION = re.compile(r"^\d+\.\d+\.\d+$")


def _version_key(version: str) -> tuple[int, ...]:
    """A dotted profile version as a tuple of integers, so versions compare numerically."""
    return tuple(int(part) for part in version.split("."))


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _version_on(wa, workload_id: str, profile_arn: str) -> list[str]:
    """The profile versions the workload records for ``profile_arn``."""
    profiles = wa.get_workload(WorkloadId=workload_id)["Workload"].get("Profiles", [])
    return [p["ProfileVersion"] for p in profiles if p["ProfileArn"] == profile_arn]


def _notices(wa, workload_id: str, profile_arn: str) -> list[dict]:
    out, token = [], None
    while True:
        kw = {"WorkloadId": workload_id, "MaxResults": 50}
        if token:
            kw["NextToken"] = token
        page = wa.list_profile_notifications(**kw)
        out.extend(n for n in page.get("NotificationSummaries", []) if n.get("ProfileArn") == profile_arn)
        token = page.get("NextToken")
        if not token:
            return out


def _poll(read, done, budget_s: float):
    """Read until ``done(value)`` holds or the budget runs out; returns the last value."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value) or time.monotonic() > deadline:
            return value
        time.sleep(2)


@tags("axis:happy-path", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A workload keeps the profile version it was associated with after the profile changes,
    is told a newer version exists, and moves to it only when the profile is upgraded on it.

    Reference: https://docs.aws.amazon.com/wellarchitected/latest/userguide/notifications.html
    """
    wa = ctx.client("wellarchitected")
    questions = wa.get_profile_template()["ProfileTemplate"]["TemplateQuestions"]
    multi = [q for q in questions if q.get("MaxSelectedChoices", 1) >= 2 and len(q["QuestionChoices"]) >= 3]
    assert multi, f"no template question takes two choices: {[q['QuestionId'] for q in questions]!r}"
    target = multi[0]
    answers = [
        {"QuestionId": q["QuestionId"], "SelectedChoiceIds": [q["QuestionChoices"][0]["ChoiceId"]]}
        for q in questions
    ]

    wid = wa.create_workload(
        WorkloadName=ctx.unique_name("sim2real-behav-wa-upg-"), Description="Workload following a profile",
        Environment="PREPRODUCTION", Lenses=["wellarchitected"], AwsRegions=[ctx.region],
        ReviewOwner="Paulo Santos", ClientRequestToken=ctx.unique_name("wl-"), Tags=_TAGS,
    )["WorkloadId"]
    ctx.on_cleanup(_teardown(
        lambda: wa.delete_workload(WorkloadId=wid, ClientRequestToken=ctx.unique_name("del-")),
        "ResourceNotFoundException",
    ))

    created = wa.create_profile(
        ProfileName=ctx.unique_name("sim2real-behav-wa-prof-"), ProfileDescription="Priorities for intake",
        ProfileQuestions=answers, ClientRequestToken=ctx.unique_name("prof-"), Tags=_TAGS,
    )
    arn, first = created["ProfileArn"], created["ProfileVersion"]
    ctx.on_cleanup(_teardown(
        lambda: wa.delete_profile(ProfileArn=arn, ClientRequestToken=ctx.unique_name("del-")),
        "ResourceNotFoundException",
    ))
    assert _PROFILE_ARN.match(arn), f"CreateProfile returned a ProfileArn of unexpected shape ({len(arn)} chars)"
    assert _VERSION.match(first), f"CreateProfile returned ProfileVersion {first!r}, not MAJOR.MINOR.PATCH"

    wa.associate_profiles(WorkloadId=wid, ProfileArns=[arn])
    assert _version_on(wa, wid, arn) == [first], (
        f"the workload records {_version_on(wa, wid, arn)!r}, not the associated version {first!r}"
    )

    picked = [c["ChoiceId"] for c in target["QuestionChoices"][1:3]]
    latest = wa.update_profile(
        ProfileArn=arn, ProfileQuestions=[{"QuestionId": target["QuestionId"], "SelectedChoiceIds": picked}],
    )["Profile"]["ProfileVersion"]
    assert _VERSION.match(latest), f"UpdateProfile returned ProfileVersion {latest!r}, not MAJOR.MINOR.PATCH"
    assert _version_key(latest) > _version_key(first), (
        f"changing an answer moved the profile from version {first!r} to {latest!r}, not to a later one"
    )
    stored = {q["QuestionId"]: q.get("SelectedChoiceIds") for q in wa.get_profile(ProfileArn=arn)["Profile"]["ProfileQuestions"]}
    assert sorted(stored.get(target["QuestionId"]) or []) == sorted(picked), (
        f"the updated answer reads back as {stored.get(target['QuestionId'])!r}, expected {picked!r}"
    )

    assert _version_on(wa, wid, arn) == [first], (
        f"the workload moved to {_version_on(wa, wid, arn)!r} before any upgrade"
    )
    budget = max(30.0, min(120.0, ctx.time_left() - 90))
    notices = _poll(lambda: _notices(wa, wid, arn), bool, budget)
    seen = [(n.get("Type"), n.get("CurrentProfileVersion"), n.get("LatestProfileVersion")) for n in notices]
    assert seen == [("PROFILE_ANSWERS_UPDATED", first, latest)], (
        f"the workload's notifications for the profile were {seen!r}"
    )

    wa.upgrade_profile_version(WorkloadId=wid, ProfileArn=arn, ClientRequestToken=ctx.unique_name("upg-"))
    assert _version_on(wa, wid, arn) == [latest], (
        f"after the upgrade the workload records {_version_on(wa, wid, arn)!r}, expected {latest!r}"
    )
    after = _poll(lambda: _notices(wa, wid, arn), lambda v: not v, budget)
    assert after == [], f"the upgraded workload still carries notifications {after!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
