"""update-voice-connector-name-outside-pattern-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-voice-connector-name-outside-pattern-rejected"
GROUP = "voice-connectors"
SERVICES = ["chime-sdk-voice"]

_ID = re.compile(r"^([a-z0-9]{21,22}|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})$")


def _gone_ok(undo):
    """Run ``undo``; NotFoundException means the connector is already gone, anything else raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFoundException":
                raise

    return run_undo


def _refused(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; an accepted call raises with its answer."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code", ""), err.get("Message", "")
    raise AssertionError(f"the update was accepted instead of refused: {answer!r}")


def _name_until(voice, vc_id: str, want: str, budget_s: float) -> dict:
    """Re-read the connector until GetVoiceConnector reports ``want`` as its name."""
    deadline = time.monotonic() + budget_s
    last = None
    while True:
        try:
            last = voice.get_voice_connector(VoiceConnectorId=vc_id)["VoiceConnector"]
            if last["Name"] == want:
                return last
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFoundException":
                raise
        if time.monotonic() > deadline:
            raise AssertionError(
                f"GetVoiceConnector never reported name {want!r} in {budget_s:.0f}s; last read "
                f"{(last or {}).get('Name')!r}"
            )
        time.sleep(2)


def _listed_name(voice, vc_id: str) -> str | None:
    """The name ListVoiceConnectors reports for ``vc_id``, or None when it is not listed."""
    token = None
    for _ in range(40):
        kwargs = {"NextToken": token} if token else {}
        page = voice.list_voice_connectors(**kwargs)
        for vc in page["VoiceConnectors"]:
            if vc["VoiceConnectorId"] == vc_id:
                return vc["Name"]
        token = page.get("NextToken")
        if not token:
            return None
    raise AssertionError("ListVoiceConnectors kept returning NextToken after 40 pages")


def _name_holds(voice, vc_id: str, want: str, refused: str, reads: int) -> None:
    """Read the connector ``reads`` times, 2 s apart; each Get and List read keeps ``want``."""
    for n in range(reads):
        got = voice.get_voice_connector(VoiceConnectorId=vc_id)["VoiceConnector"]["Name"]
        assert got != refused, f"read {n + 1} reports the refused name {got!r}"
        assert got == want, f"read {n + 1} after the refused rename reports {got!r}, expected {want!r}"
        listed = _listed_name(voice, vc_id)
        assert listed == want, f"listing {n + 1} after the refused rename reports {listed!r}, expected {want!r}"
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """UpdateVoiceConnector renames a connector in place, keeping its id, ARN and creation time,
    while a name with a character outside [a-zA-Z0-9 _.-] is refused and leaves the name as it was.
    """
    voice = ctx.client("chime-sdk-voice")
    left = ctx.time_left()
    budget = max(30.0, min(180.0, (left if left is not None else 600.0) / 4))

    original = ctx.unique_name("rename-")
    vc = voice.create_voice_connector(
        Name=original, AwsRegion=ctx.region, RequireEncryption=True,
        Tags=[{"Key": "purpose", "Value": CHECK}],
    )["VoiceConnector"]
    vc_id = vc["VoiceConnectorId"]
    ctx.on_cleanup(_gone_ok(lambda: voice.delete_voice_connector(VoiceConnectorId=vc_id)))
    assert _ID.match(vc_id), f"CreateVoiceConnector returned an id of unexpected shape: {vc_id!r}"
    arn = vc["VoiceConnectorArn"]
    arn_shape = rf"arn:aws[a-z-]*:chime:{re.escape(ctx.region)}:{ctx.account}:vc/{re.escape(vc_id)}"
    assert re.fullmatch(arn_shape, arn), (
        f"connector ARN {vc['VoiceConnectorArn']!r} is not the vc/<id> ARN in this account and Region"
    )
    before = _name_until(voice, vc_id, original, budget)

    renamed = f"{original} v2"
    out = voice.update_voice_connector(
        VoiceConnectorId=vc_id, Name=renamed, RequireEncryption=True
    )["VoiceConnector"]
    assert out["VoiceConnectorId"] == vc_id, "UpdateVoiceConnector answered for a different connector id"
    assert out["VoiceConnectorArn"] == arn, "UpdateVoiceConnector changed the connector ARN"
    assert out["Name"] == renamed, f"update answered name {out['Name']!r}, expected {renamed!r}"
    assert out["RequireEncryption"] is True, (
        f"update answered RequireEncryption {out.get('RequireEncryption')!r}, expected True"
    )
    assert out["CreatedTimestamp"] == before["CreatedTimestamp"], (
        f"rename moved CreatedTimestamp from {before['CreatedTimestamp']!r} to {out['CreatedTimestamp']!r}"
    )
    assert out["UpdatedTimestamp"] >= out["CreatedTimestamp"], (
        f"UpdatedTimestamp {out['UpdatedTimestamp']!r} precedes CreatedTimestamp {out['CreatedTimestamp']!r}"
    )
    after = _name_until(voice, vc_id, renamed, budget)
    assert after["RequireEncryption"] is True, "GetVoiceConnector lost RequireEncryption after the rename"
    assert _listed_name(voice, vc_id) == renamed, "ListVoiceConnectors does not report the new name"

    bad = f"{original}!v3"
    got = _refused(
        lambda: voice.update_voice_connector(VoiceConnectorId=vc_id, Name=bad, RequireEncryption=True)
    )
    code, message = got
    assert code == "ValidationException", f"renaming to a name with '!' answered code {code!r}"
    head = "1 validation error detected: Value '"
    tail = (
        "' at 'name' failed to satisfy constraint: "
        "Member must satisfy regular expression pattern: [a-zA-Z0-9 _.-]+"
    )
    assert message.startswith(head) and message.endswith(tail), (
        f"refusal message does not read {head!r}<name>{tail!r}; got {message.replace(bad, '<name>')!r}"
    )
    assert message[len(head):-len(tail)] == bad, "the refusal message does not quote the refused name"
    _name_holds(voice, vc_id, renamed, bad, 3)

    fixed = f"{original}.v3"
    out = voice.update_voice_connector(
        VoiceConnectorId=vc_id, Name=fixed, RequireEncryption=True
    )["VoiceConnector"]
    assert out["Name"] == fixed, f"the legal rename answered name {out['Name']!r}, expected {fixed!r}"
    final = _name_until(voice, vc_id, fixed, budget)
    assert final["Name"] != bad, "the connector ended under the refused name"
    assert _listed_name(voice, vc_id) == fixed, "ListVoiceConnectors does not report the legal rename"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
