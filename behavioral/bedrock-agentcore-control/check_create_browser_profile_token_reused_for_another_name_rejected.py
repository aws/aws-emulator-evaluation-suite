"""create-browser-profile-token-reused-for-another-name-rejected."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-browser-profile-token-reused-for-another-name-rejected"
GROUP = "idempotency"
SERVICES = ["bedrock-agentcore-control"]

# BrowserProfileId in the API model.
_PROFILE_ID = re.compile(r"[a-zA-Z][a-zA-Z0-9_]{0,47}-[a-zA-Z0-9]{10}")


def _profile_name(ctx, stem: str) -> str:
    """Letters, digits and underscores, starting with a letter, at most 48 characters."""
    return "".join(c if c.isalnum() else "_" for c in ctx.unique_name(stem))[:48]


def _code_and_message(fn) -> tuple[str, str]:
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request was accepted: {out!r}")


def _listed_names(bac) -> set[str]:
    names: set[str] = set()
    kwargs: dict = {"maxResults": 50}
    for _ in range(40):
        page = bac.list_browser_profiles(**kwargs)
        names.update(p["name"] for p in page["profileSummaries"])
        if not page.get("nextToken"):
            return names
        kwargs["nextToken"] = page["nextToken"]
    raise AssertionError("ListBrowserProfiles still paging after 40 pages")


def _remove(bac, profile_id: str) -> None:
    """Delete the profile, then wait until it reads as gone or DELETED."""
    try:
        bac.delete_browser_profile(profileId=profile_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + 45
    while time.monotonic() < deadline:
        try:
            if bac.get_browser_profile(profileId=profile_id)["status"] == "DELETED":
                return
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"browser profile {profile_id} still not deleted after 45s")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateBrowserProfile refuses a client token already spent on another profile when the name
    differs (ConflictException), creates nothing for it, and the same name under a fresh token works.
    """
    bac = ctx.client("bedrock-agentcore-control")
    token = uuid.uuid4().hex + "tok"
    first_name = _profile_name(ctx, "sim2real_bpfirst_")
    other_name = _profile_name(ctx, "sim2real_bpother_")

    first = bac.create_browser_profile(
        name=first_name, description="first profile", clientToken=token, tags={"sim2real": CHECK}
    )
    first_id = first["profileId"]
    ctx.on_cleanup(lambda: _remove(bac, first_id))
    assert _PROFILE_ID.fullmatch(first_id), f"the first profileId has the wrong shape ({len(first_id)} chars)"

    got = _code_and_message(
        lambda: bac.create_browser_profile(
            name=other_name, description="first profile", clientToken=token, tags={"sim2real": CHECK}
        )
    )
    # The message names the profile the token was first spent on, not the requested name.
    expected = (
        "ConflictException",
        f"Same client token used with different request parameters for resource id: {first_id}",
    )
    assert got == expected, f"reusing the token for another name answered {got!r}"

    names = _listed_names(bac)
    assert first_name in names, "the profile the token created is missing from ListBrowserProfiles"
    assert other_name not in names, "the refused request still created a profile under the other name"
    kept = bac.get_browser_profile(profileId=first_id)
    assert (kept["name"], kept.get("description")) == (first_name, "first profile"), (
        f"the first profile changed to {(kept['name'], kept.get('description'))!r}"
    )

    control = bac.create_browser_profile(
        name=other_name, description="first profile", clientToken=uuid.uuid4().hex + "ctl",
        tags={"sim2real": CHECK},
    )
    control_id = control["profileId"]
    ctx.on_cleanup(lambda: _remove(bac, control_id))
    assert _PROFILE_ID.fullmatch(control_id), f"the control profileId has the wrong shape ({len(control_id)} chars)"
    assert control_id != first_id, "a fresh token for the other name returned the first profile"
    shown = bac.get_browser_profile(profileId=control_id)
    assert shown["name"] == other_name, f"GetBrowserProfile names the control profile {shown['name']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
