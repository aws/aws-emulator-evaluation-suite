"""profile-versions-keep-their-own-selections."""
from __future__ import annotations

import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "profile-versions-keep-their-own-selections"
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


def _templated(refusal, **known):
    """The refusal with each run-specific value replaced by its {placeholder}, so the message is
    graded on its template; a value missing from the message leaves it unmasked and fails."""
    code, message = refusal
    for key, value in known.items():
        message = message.replace(value, "{" + key + "}")
    return code, message


def _selections(profile):
    return {q["QuestionId"]: sorted(q["SelectedChoiceIds"]) for q in profile["ProfileQuestions"]}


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


@tags("axis:happy-path", "cap:c1", "concern:representation", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A profile may select as many choices as the template's maximum for a question; an update makes
    a new version while the earlier version stays readable with its own selections, until deletion.
    """
    wa = ctx.client("wellarchitected")
    questions = wa.get_profile_template()["ProfileTemplate"]["TemplateQuestions"]
    multi = max(questions, key=lambda q: q["MaxSelectedChoices"])
    top = multi["MaxSelectedChoices"]
    assert 1 < top <= len(multi["QuestionChoices"]), (
        f"no template question allows several choices: {[(q['QuestionId'], q['MaxSelectedChoices']) for q in questions]!r}"
    )

    def answers(count_for_multi, offset):
        out = []
        for q in questions:
            n = count_for_multi if q["QuestionId"] == multi["QuestionId"] else q["MinSelectedChoices"]
            ids = [c["ChoiceId"] for c in q["QuestionChoices"]]
            out.append({"QuestionId": q["QuestionId"], "SelectedChoiceIds": ids[offset:offset + n]})
        return out

    wide = answers(top, 0)
    name = ctx.unique_name("sim2real-behav-waver-")
    created = wa.create_profile(
        ProfileName=name,
        ProfileDescription="profile at the template's choice maximum",
        ProfileQuestions=wide,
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
    expected_v1 = {a["QuestionId"]: sorted(a["SelectedChoiceIds"]) for a in wide}
    got_v1 = _selections(wa.get_profile(ProfileArn=arn)["Profile"])
    assert got_v1 == expected_v1, f"the profile holds {got_v1!r}, it was created with {expected_v1!r}"

    narrow = answers(multi["MinSelectedChoices"], 1)
    v2 = wa.update_profile(ProfileArn=arn, ProfileQuestions=narrow)["Profile"]["ProfileVersion"]
    assert v2 != v1, f"updating the answers kept version {v1!r}"
    expected_v2 = {a["QuestionId"]: sorted(a["SelectedChoiceIds"]) for a in narrow}
    latest = wa.get_profile(ProfileArn=arn)["Profile"]
    assert (latest["ProfileVersion"], _selections(latest)) == (v2, expected_v2), (
        f"the current profile is {latest['ProfileVersion']!r} with {_selections(latest)!r}, "
        f"expected {v2!r} with {expected_v2!r}"
    )
    older = wa.get_profile(ProfileArn=arn, ProfileVersion=v1)["Profile"]
    assert (older["ProfileVersion"], _selections(older)) == (v1, expected_v1), (
        f"version {v1!r} reads back as {older['ProfileVersion']!r} with {_selections(older)!r}, "
        f"expected its original selections {expected_v1!r}"
    )
    listed = [(p["ProfileArn"], p["ProfileVersion"]) for p in _named(wa, name)]
    assert listed == [(arn, v2)], f"ListProfiles by name shows {listed!r}, expected the profile at {v2!r}"

    wa.delete_profile(ProfileArn=arn, ClientRequestToken=str(uuid.uuid4()))
    got = _templated(_refusal(lambda: wa.get_profile(ProfileArn=arn)), arn=arn)
    assert got == ("ResourceNotFoundException", "[ResourceNotFound] PROFILE with id {arn} not found"), (
        f"reading the deleted profile gave {got!r}"
    )
    gone = _templated(_refusal(lambda: wa.update_profile(ProfileArn=arn, ProfileQuestions=wide)), arn=arn)
    assert gone == ("ResourceNotFoundException", "[ResourceNotFound] PROFILE with id {arn} not found"), (
        f"updating the deleted profile gave {gone!r}"
    )
    assert _named(wa, name) == [], f"the deleted profile still lists: {_named(wa, name)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
