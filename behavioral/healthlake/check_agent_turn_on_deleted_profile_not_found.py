"""agent-turn-on-deleted-profile-not-found."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "agent-turn-on-deleted-profile-not-found"
GROUP = "agent"
SERVICES = ["healthlake"]

_PROFILE_ID = re.compile(r"[a-f0-9]{32}")
_PROMPT = {"Body": "Summarise what this C-CDA profile maps, in one sentence.", "Type": "normal"}


def _refusal(fn) -> tuple[str, str]:
    """(code, message) ``fn`` is refused with; raises when the call goes through."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call returned {result!r}")


def _stream_kinds(response) -> list[str]:
    return [next(iter(event)) for event in response["AgentResponse"]]


def _gone_on_get(ctx, healthlake, profile_id: str) -> str:
    """Poll GetDataTransformationProfile, within the check's remaining time, until the deleted profile
    reads as not found, and return the not-found message."""
    while ctx.time_left() > 30:
        try:
            healthlake.get_data_transformation_profile(ProfileId=profile_id)
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] == "ResourceNotFoundException":
                return err.get("Message", "")
            raise
        time.sleep(2)
    raise AssertionError("the deleted profile never read as not found before the check ran out of time")


@tags("axis:rejection", "cap:c1", "cap:c6", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """The agent serves a turn on a live profile, and once that profile is deleted the same turn is
    refused with ResourceNotFoundException naming the profile's draft version.
    """
    healthlake = ctx.client("healthlake")
    created = healthlake.create_data_transformation_profile(
        SourceFormat="CCDA",
        ProfileName=ctx.unique_name("sim2real-agentgone-"),
        Source={"ProfileMapping": {"ProfileMapping": {"Resources/Condition.vm": '{"resourceType": "Condition"}'}}},
        Tags={"sim2real": CHECK},
    )
    profile_id = created["ProfileId"]

    def _delete_if_present() -> None:
        try:
            healthlake.delete_data_transformation_profile(ProfileId=profile_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    ctx.on_cleanup(_delete_if_present)
    assert _PROFILE_ID.fullmatch(profile_id), (
        f"CreateDataTransformationProfile returned a ProfileId of length {len(profile_id)} that is not 32 lowercase hex"
    )

    kinds = _stream_kinds(healthlake.update_profile_with_agent(ProfileId=profile_id, InputMessage=_PROMPT))
    assert "ErrorEvent" not in kinds, f"the turn on the live profile reported an error event: {kinds!r}"
    assert kinds and kinds[-1] == "EndOfOutputEvent", f"the live turn did not end with EndOfOutputEvent: {kinds!r}"

    deleted = healthlake.delete_data_transformation_profile(ProfileId=profile_id)
    assert deleted["ProfileId"] == profile_id, "DeleteDataTransformationProfile echoed a different ProfileId"

    gone = _gone_on_get(ctx, healthlake, profile_id)
    assert gone.startswith("Profile '") and gone.endswith("' not found") and "version" not in gone, (
        f"reading the deleted profile answered message {gone!r}, expected \"Profile '<id>' not found\""
    )

    code, message = _refusal(lambda: healthlake.update_profile_with_agent(ProfileId=profile_id, InputMessage=_PROMPT))
    assert code == "ResourceNotFoundException", f"an agent turn on the deleted profile answered code {code!r}"
    assert message.startswith("Profile '") and message.endswith("' version 0 not found"), (
        f"an agent turn on the deleted profile answered message {message!r}, "
        "expected \"Profile '<id>' version 0 not found\""
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
