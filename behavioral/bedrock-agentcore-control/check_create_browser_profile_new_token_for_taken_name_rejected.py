"""create-browser-profile-new-token-for-taken-name-rejected."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-browser-profile-new-token-for-taken-name-rejected"
GROUP = "idempotency"
SERVICES = ["bedrock-agentcore-control"]


def _profile_name(ctx) -> str:
    """A browser profile name: a letter first, then letters, digits and underscores, at most 48."""
    raw = ctx.unique_name("sim2realbpidem")
    kept = "".join(ch if ch.isalnum() else "_" for ch in raw)
    return kept[:48]


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        outcome = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request was expected to be refused but returned {outcome!r}")


def _profiles_named(bac, name: str) -> list[dict]:
    """Every listed browser profile whose name is ``name``, across all pages."""
    found: list[dict] = []
    kwargs: dict = {"maxResults": 50}
    while True:
        page = bac.list_browser_profiles(**kwargs)
        found.extend(p for p in page["profileSummaries"] if p.get("name") == name)
        token = page.get("nextToken")
        if not token:
            return found
        kwargs["nextToken"] = token


def _wait_listed(bac, name: str, *, budget_s: float = 60.0) -> list[dict]:
    """Poll the listing until a profile named ``name`` appears; raise when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        seen = _profiles_named(bac, name)
        if seen:
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"no profile named {name!r} listed within {budget_s}s")
        time.sleep(2)


def _delete_profile(bac, profile_id: str, *, budget_s: float = 90.0) -> None:
    """Delete the profile and wait until a read finds it gone or DELETED; other errors raise."""
    try:
        bac.delete_browser_profile(profileId=profile_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + budget_s
    while True:
        try:
            status = bac.get_browser_profile(profileId=profile_id)["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if status == "DELETED":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"browser profile still {status!r} after {budget_s}s")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Replaying CreateBrowserProfile with its client token returns the same profile and adds none,
    while the same name under a fresh token is refused with ConflictException.
    """
    bac = ctx.client("bedrock-agentcore-control")
    name = _profile_name(ctx)
    first_token = uuid.uuid4().hex + "a"
    params = {
        "name": name,
        "description": "sim2real profile created once under one client token",
        "tags": {"sim2real": CHECK},
    }

    first = bac.create_browser_profile(clientToken=first_token, **params)
    profile_id = first["profileId"]
    ctx.on_cleanup(lambda pid=profile_id: _delete_profile(bac, pid))
    assert re.fullmatch(re.escape(name) + r"-[a-zA-Z0-9]{10}", profile_id), (
        f"the profileId is not the name, a hyphen and ten alphanumerics: {len(profile_id)} chars"
    )
    assert re.fullmatch(
        rf"arn:aws[^:]*:bedrock-agentcore:{re.escape(ctx.region)}:{ctx.account}"
        rf":browser-profile/{re.escape(profile_id)}",
        first["profileArn"],
    ), "the profileArn is not this account's and Region's browser-profile ARN for the profileId"
    assert first["status"] == "READY", f"a new browser profile reported {first['status']!r}"

    replay = bac.create_browser_profile(clientToken=first_token, **params)
    if replay["profileId"] != profile_id:
        ctx.on_cleanup(lambda pid=replay["profileId"]: _delete_profile(bac, pid))
    assert replay["profileId"] == profile_id, "the token replay returned a different profile id"
    assert replay["profileArn"] == first["profileArn"], "the token replay returned another ARN"
    assert replay["createdAt"] == first["createdAt"], (
        f"the token replay reported createdAt {replay['createdAt']!r}, "
        f"the original {first['createdAt']!r}"
    )

    listed = _wait_listed(bac, name)
    assert [p["profileId"] for p in listed] == [profile_id], (
        f"after the replay {len(listed)} profile(s) carry the name, expected exactly the original"
    )

    code, message = _refusal(
        lambda: bac.create_browser_profile(clientToken=uuid.uuid4().hex + "b", **params)
    )
    assert code == "ConflictException", f"a fresh token for a taken name gave {code!r}: {message!r}"
    # The message names the requested profile between these two fixed parts.
    assert message.startswith("Browser profile with name '") and message.endswith(
        "' already exists in this account"
    ), f"the conflict message was {message!r}"

    after = _profiles_named(bac, name)
    assert [p["profileId"] for p in after] == [profile_id], (
        f"the refused create left {len(after)} profile(s) under the name, expected only the original"
    )
    original = bac.get_browser_profile(profileId=profile_id)
    assert original["status"] == "READY", f"the original profile is now {original['status']!r}"
    assert original["description"] == params["description"], (
        f"the original profile's description changed to {original.get('description')!r}"
    )

    again = bac.create_browser_profile(clientToken=first_token, **params)
    assert again["profileId"] == profile_id, (
        "after the refusal the original token no longer returns the original profile"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
