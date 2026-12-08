"""deleted-profile-stays-on-its-workload."""
from __future__ import annotations

import re
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deleted-profile-stays-on-its-workload"
GROUP = "profiles"
SERVICES = ["wellarchitected"]

_TAG = {"sim2real": "deleted-profile-stays-on-its-workload"}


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


def _template_answers(wa) -> list:
    """Every template question answered with the fewest leading choices it accepts."""
    out = []
    for q in wa.get_profile_template()["ProfileTemplate"]["TemplateQuestions"]:
        count = max(1, q.get("MinSelectedChoices", 1))
        out.append({"QuestionId": q["QuestionId"],
                    "SelectedChoiceIds": [c["ChoiceId"] for c in q["QuestionChoices"][:count]]})
    assert out, "GetProfileTemplate returned no questions to answer"
    return out


def _workload(ctx, wa, profile_arn) -> str:
    """A workload created with ``profile_arn`` attached, deleted at the end."""
    wid = wa.create_workload(
        WorkloadName=ctx.unique_name("sim2real-behav-wa-wl-"),
        Description="Workload carrying a business profile from creation",
        Environment="PRODUCTION",
        Lenses=["wellarchitected"],
        AwsRegions=[ctx.region],
        ReviewOwner="Richard Roe",
        ProfileArns=[profile_arn],
        ClientRequestToken=str(uuid.uuid4()),
        Tags=_TAG,
    )["WorkloadId"]
    ctx.on_cleanup(_teardown(
        lambda: wa.delete_workload(WorkloadId=wid, ClientRequestToken=str(uuid.uuid4())),
        "ResourceNotFoundException",
    ))
    assert re.fullmatch(r"[0-9a-f]{32}", wid), f"CreateWorkload returned a {len(wid)}-character id"
    return wid


def _listed(wa, prefix) -> list:
    pages = []
    kwargs = {"ProfileNamePrefix": prefix, "MaxResults": 50}
    while True:
        page = wa.list_profiles(**kwargs)
        pages.extend(s["ProfileArn"] for s in page.get("ProfileSummaries", []))
        if not page.get("NextToken"):
            return pages
        kwargs["NextToken"] = page["NextToken"]


@tags("axis:happy-path", "cap:c2", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """Deleting a profile leaves it on the workload created with it, while the profile stops
    reading, stops listing and can no longer be attached to a new workload.

    Reference: https://docs.aws.amazon.com/wellarchitected/latest/userguide/tool-deleting-profiles.html
    """
    wa = ctx.client("wellarchitected")
    name = ctx.unique_name("sim2real-behav-wa-prof-")
    created = wa.create_profile(
        ProfileName=name,
        ProfileDescription="Profile deleted while a workload uses it",
        ProfileQuestions=_template_answers(wa),
        ClientRequestToken=str(uuid.uuid4()),
        Tags=_TAG,
    )
    arn = created["ProfileArn"]
    ctx.on_cleanup(_teardown(
        lambda: wa.delete_profile(ProfileArn=arn, ClientRequestToken=str(uuid.uuid4())),
        "ResourceNotFoundException",
    ))
    assert re.fullmatch(rf"arn:aws:wellarchitected:{ctx.region}:{ctx.account}:profile/[a-z0-9]+", arn), (
        f"CreateProfile returned a {len(arn)}-character ARN outside the profile form"
    )
    version = created["ProfileVersion"]

    wid = _workload(ctx, wa, arn)
    held = wa.get_workload(WorkloadId=wid)["Workload"].get("Profiles", [])
    assert [(p["ProfileArn"] == arn, p["ProfileVersion"]) for p in held] == [(True, version)], (
        f"the new workload holds {len(held)} profile(s), versions "
        f"{[p.get('ProfileVersion') for p in held]!r}; expected this profile at {version!r}"
    )

    assert arn in _listed(wa, name), "the new profile does not list under its name prefix"

    wa.delete_profile(ProfileArn=arn, ClientRequestToken=str(uuid.uuid4()))

    code, message = _refusal(lambda: wa.get_profile(ProfileArn=arn))
    assert code == "ResourceNotFoundException", f"reading the deleted profile gave {code!r}: {message!r}"
    assert arn in message, f"the refusal does not name the profile: {message!r}"
    assert message.replace(arn, "<profile-arn>") == "[ResourceNotFound] PROFILE with id <profile-arn> not found", (
        f"unexpected message {message!r}"
    )

    assert arn not in _listed(wa, name), "the deleted profile still lists under its name prefix"

    held = wa.get_workload(WorkloadId=wid)["Workload"].get("Profiles", [])
    assert [(p["ProfileArn"] == arn, p["ProfileVersion"]) for p in held] == [(True, version)], (
        f"after the delete the workload holds {len(held)} profile(s), versions "
        f"{[p.get('ProfileVersion') for p in held]!r}; expected the deleted profile kept"
    )

    code, message = _refusal(lambda: _workload(ctx, wa, arn))
    assert code == "ResourceNotFoundException", (
        f"a new workload naming the deleted profile gave {code!r}: {message!r}"
    )
    assert arn in message, f"the refusal does not name the profile: {message!r}"
    assert message.replace(arn, "<profile-arn>") == "[ResourceNotFound] PROFILE with id <profile-arn> not found", (
        f"unexpected message {message!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
