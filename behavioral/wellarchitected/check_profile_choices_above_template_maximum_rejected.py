"""profile-choices-above-template-maximum-rejected."""
from __future__ import annotations

import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "profile-choices-above-template-maximum-rejected"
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


def _refusal(fn):
    """(code, message) of the error fn() raises; a success is itself the failure."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _named(wa, prefix):
    """Every profile summary whose name starts with prefix, across pages."""
    out, token = [], None
    while True:
        kwargs = {"ProfileNamePrefix": prefix, "MaxResults": 50}
        if token:
            kwargs["NextToken"] = token
        page = wa.list_profiles(**kwargs)
        out.extend(page["ProfileSummaries"])
        token = page.get("NextToken")
        if not token:
            return out


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateProfile refuses one choice more than the template's maximum for a question and creates
    nothing, while the same profile at exactly the maximum is accepted.
    """
    wa = ctx.client("wellarchitected")
    questions = wa.get_profile_template()["ProfileTemplate"]["TemplateQuestions"]
    multi = max(questions, key=lambda q: q["MaxSelectedChoices"])
    top = multi["MaxSelectedChoices"]
    assert top < len(multi["QuestionChoices"]), (
        f"question {multi['QuestionId']!r} offers {len(multi['QuestionChoices'])} choices, "
        f"none beyond its maximum {top}"
    )

    def answers(count_for_multi):
        out = []
        for q in questions:
            n = count_for_multi if q["QuestionId"] == multi["QuestionId"] else q["MinSelectedChoices"]
            out.append({
                "QuestionId": q["QuestionId"],
                "SelectedChoiceIds": [c["ChoiceId"] for c in q["QuestionChoices"][:n]],
            })
        return out

    refused_name = ctx.unique_name("sim2real-behav-wamax-")

    def _drop_if_accepted(prefix=refused_name):
        for p in _named(wa, prefix):
            _teardown(
                lambda a=p["ProfileArn"]: wa.delete_profile(
                    ProfileArn=a, ClientRequestToken=str(uuid.uuid4())),
                "ResourceNotFoundException",
            )()

    ctx.on_cleanup(_drop_if_accepted)
    got = _refusal(lambda: wa.create_profile(
        ProfileName=refused_name,
        ProfileDescription="profile one choice over the maximum",
        ProfileQuestions=answers(top + 1),
        ClientRequestToken=str(uuid.uuid4()),
        Tags={"sim2real": CHECK},
    ))
    expected = (
        "ValidationException",
        f"[Validation] SelectedChoiceIds for '{multi['QuestionId']}' exceeded maximum size of {top}.",
    )
    assert got == expected, f"one choice over the maximum gave {got!r}, expected {expected!r}"
    assert _named(wa, refused_name) == [], (
        f"the refused profile exists anyway: {_named(wa, refused_name)!r}"
    )

    accepted_name = ctx.unique_name("sim2real-behav-wamax-")
    arn = wa.create_profile(
        ProfileName=accepted_name,
        ProfileDescription="profile at the maximum",
        ProfileQuestions=answers(top),
        ClientRequestToken=str(uuid.uuid4()),
        Tags={"sim2real": CHECK},
    )["ProfileArn"]
    ctx.on_cleanup(_teardown(
        lambda a=arn: wa.delete_profile(ProfileArn=a, ClientRequestToken=str(uuid.uuid4())),
        "ResourceNotFoundException",
    ))
    held = next(
        q["SelectedChoiceIds"] for q in wa.get_profile(ProfileArn=arn)["Profile"]["ProfileQuestions"]
        if q["QuestionId"] == multi["QuestionId"]
    )
    want = [c["ChoiceId"] for c in multi["QuestionChoices"][:top]]
    assert sorted(held) == sorted(want), f"the accepted profile holds {held!r}, expected {want!r}"
    listed = [p["ProfileArn"] for p in _named(wa, accepted_name)]
    assert listed == [arn], f"ListProfiles by name shows {listed!r} for the accepted profile"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
