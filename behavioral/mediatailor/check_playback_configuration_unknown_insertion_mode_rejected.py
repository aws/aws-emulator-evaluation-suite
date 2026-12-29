"""playback-configuration-unknown-insertion-mode-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "playback-configuration-unknown-insertion-mode-rejected"
GROUP = "playback-configuration"
SERVICES = ["mediatailor"]

_SOURCE = "https://example.com/vod-origin"
_DECISIONS = "https://example.com/ad-decisions"
_UNKNOWN_MODE = "GUIDED_ONLY"
_REFUSAL = (
    "InsertionMode has an invalid value. Accepted values are: ['STITCHED_ONLY', 'PLAYER_SELECT']"
)


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but answered {answer!r}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An InsertionMode outside STITCHED_ONLY and PLAYER_SELECT is refused with BadRequestException,
    neither creating a configuration nor changing a stored one; PLAYER_SELECT is then accepted.
    """
    mt = ctx.client("mediatailor")
    name = ctx.unique_name("sim2real-mt-badmode-")
    fresh = ctx.unique_name("sim2real-mt-badnew-")

    mt.put_playback_configuration(
        Name=name, VideoContentSourceUrl=_SOURCE, AdDecisionServerUrl=_DECISIONS,
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_teardown(lambda n=name: mt.delete_playback_configuration(Name=n),
                             "NotFoundException"))
    before = mt.get_playback_configuration(Name=name)
    assert before.get("InsertionMode") == "STITCHED_ONLY", (
        f"the stored configuration started with InsertionMode {before.get('InsertionMode')!r}"
    )

    # Registered before the refused put, so an unexpected acceptance does not leak.
    ctx.on_cleanup(_teardown(lambda n=fresh: mt.delete_playback_configuration(Name=n),
                             "NotFoundException"))
    code, message = _refusal(lambda: mt.put_playback_configuration(
        Name=fresh, VideoContentSourceUrl=_SOURCE, AdDecisionServerUrl=_DECISIONS,
        InsertionMode=_UNKNOWN_MODE, Tags={"sim2real": CHECK},
    ))
    assert code == "BadRequestException", f"a new configuration's unknown mode gave {code}: {message!r}"
    assert message == _REFUSAL, f"unexpected refusal message {message!r}"
    gone_code, gone_message = _refusal(lambda: mt.get_playback_configuration(Name=fresh))
    assert gone_code == "NotFoundException", (
        f"after the refused put, reading the new name gave {gone_code}: {gone_message!r}"
    )
    assert gone_message == f"configuration {fresh} not found for awsAccountId: {ctx.account}", f"unexpected not-found message {gone_message!r}"

    code, message = _refusal(lambda: mt.put_playback_configuration(
        Name=name, VideoContentSourceUrl=_SOURCE, AdDecisionServerUrl=_DECISIONS,
        InsertionMode=_UNKNOWN_MODE, Tags={"sim2real": CHECK},
    ))
    assert code == "BadRequestException", f"an existing configuration's unknown mode gave {code}: {message!r}"
    assert message == _REFUSAL, f"unexpected refusal message {message!r}"
    after = mt.get_playback_configuration(Name=name)
    assert after.get("InsertionMode") == "STITCHED_ONLY", (
        f"the refused put changed InsertionMode to {after.get('InsertionMode')!r}"
    )

    mt.put_playback_configuration(
        Name=name, VideoContentSourceUrl=_SOURCE, AdDecisionServerUrl=_DECISIONS,
        InsertionMode="PLAYER_SELECT", Tags={"sim2real": CHECK},
    )
    accepted = mt.get_playback_configuration(Name=name)
    assert accepted.get("InsertionMode") == "PLAYER_SELECT", (
        f"the legal PLAYER_SELECT put read back {accepted.get('InsertionMode')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
