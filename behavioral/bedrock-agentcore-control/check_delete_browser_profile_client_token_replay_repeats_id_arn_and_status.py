"""delete-browser-profile-client-token-replay-repeats-id-arn-and-status."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-browser-profile-client-token-replay-repeats-id-arn-and-status"
GROUP = "idempotency"
SERVICES = ["bedrock-agentcore-control"]


def _profile_name(ctx, stem: str) -> str:
    """A profile name of letters, digits and underscores, starting with a letter, 48 at most."""
    raw = ctx.unique_name(stem)
    return "".join(ch if ch.isalnum() else "_" for ch in raw)[:48]


def _refusal(call):
    """(code, message) of the refusal; a call that succeeds fails the check."""
    try:
        answer = call()
    except ClientError as err:
        return err.response["Error"]["Code"], err.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused; it returned {answer!r}")


def _delete_profile(bac, profile_id: str) -> None:
    try:
        bac.delete_browser_profile(profileId=profile_id)
    except ClientError as err:
        if err.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DeleteBrowserProfile repeated with its clientToken answers the same profile id, ARN and
    status DELETED as the first delete; a read or a delete under a new token is then not found.
    """
    bac = ctx.client("bedrock-agentcore-control")
    name = _profile_name(ctx, "sim2real_bptok_")
    made = bac.create_browser_profile(
        name=name, description="profile deleted under one client token",
        tags={"sim2real": CHECK},
    )
    profile_id = made["profileId"]
    ctx.on_cleanup(lambda pid=profile_id: _delete_profile(bac, pid))
    assert re.fullmatch(re.escape(name) + r"-[a-zA-Z0-9]{10}", profile_id), (
        f"the profile id of length {len(profile_id)} is not the name, a hyphen and a "
        "10-character suffix"
    )
    assert re.fullmatch(
        rf"arn:[^:]+:bedrock-agentcore:{re.escape(ctx.region)}:{ctx.account}:browser-profile/"
        + re.escape(profile_id),
        made["profileArn"],
    ), "the profile ARN is not this account's and Region's browser-profile ARN for the id"

    before = bac.get_browser_profile(profileId=profile_id)
    assert before["name"] == name and before["status"] == "READY", (
        f"the new profile reads as name {before['name']!r}, status {before['status']!r}"
    )

    token = ctx.unique_name("sim2real-delete-profile-replay-token-")
    first = bac.delete_browser_profile(profileId=profile_id, clientToken=token)
    assert first["profileId"] == profile_id and first["profileArn"] == made["profileArn"], (
        "the delete answered another profile than the one created"
    )
    assert first["status"] == "DELETED", f"the delete answered status {first['status']!r}"

    second = bac.delete_browser_profile(profileId=profile_id, clientToken=token)
    for field in ("profileId", "profileArn", "status"):
        assert second.get(field) == first.get(field), (
            f"the replay answered {field} {second.get(field)!r}, the first delete "
            f"{first.get(field)!r}"
        )

    for label, call in (
        ("reading the profile after the replay", lambda: bac.get_browser_profile(
            profileId=profile_id)),
        ("a delete under a new token", lambda: bac.delete_browser_profile(
            profileId=profile_id,
            clientToken=ctx.unique_name("sim2real-delete-profile-new-token-"))),
    ):
        code, message = _refusal(call)
        assert code == "ResourceNotFoundException", f"{label} answered {code!r}"
        assert message.startswith("Browser profile with ID ") and message.endswith(
            " does not exist"
        ), f"{label} was explained as {message!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
