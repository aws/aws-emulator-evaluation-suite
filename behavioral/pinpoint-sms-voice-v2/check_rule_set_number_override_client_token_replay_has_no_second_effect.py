"""rule-set-number-override-client-token-replay-has-no-second-effect."""

from __future__ import annotations

import re
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "rule-set-number-override-client-token-replay-has-no-second-effect"
GROUP = "idempotency"
SERVICES = ["pinpoint-sms-voice-v2"]

_DEST = "+12065550142"
_PC_ID = re.compile(r"^[A-Za-z0-9_-]+$")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn):
    """(Error.Code, Error.Message) of the refusal fn() raises; a success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _second(stamp) -> int:
    return int(stamp.timestamp())


def _overrides(client, pc_id):
    """Every rule set number override of one protect configuration, followed across pages."""
    found, token = [], None
    for _ in range(20):
        kwargs = {"ProtectConfigurationId": pc_id}
        if token:
            kwargs["NextToken"] = token
        page = client.list_protect_configuration_rule_set_number_overrides(**kwargs)
        found.extend(page.get("RuleSetNumberOverrides") or [])
        token = page.get("NextToken")
        if not token:
            return found
    raise AssertionError("override listing still returned a NextToken after 20 pages")


@tags("axis:happy-path", "cap:c2", "concern:representation", "concern:negative-classes",
      "plane:control")
def run(ctx) -> None:
    """Replaying a number override put with its client token returns the first result and adds
    nothing; the same token with another action is refused, a fresh token then applies it, and
    a later replay of the first put leaves that newer action in place.
    """
    client = ctx.client("pinpoint-sms-voice-v2")

    pc = client.create_protect_configuration(
        DeletionProtectionEnabled=False,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    pc_id = pc["ProtectConfigurationId"]
    ctx.on_cleanup(
        _teardown(
            lambda pid=pc_id: client.delete_protect_configuration(ProtectConfigurationId=pid),
            "ResourceNotFoundException",
        )
    )
    assert _PC_ID.fullmatch(pc_id), f"ProtectConfigurationId has an unexpected shape: {pc_id!r}"

    token = str(uuid.uuid4())

    def put(action, client_token):
        return client.put_protect_configuration_rule_set_number_override(
            ProtectConfigurationId=pc_id,
            DestinationPhoneNumber=_DEST,
            Action=action,
            ClientToken=client_token,
        )

    first = put("ALLOW", token)
    assert first["ProtectConfigurationId"] == pc_id, (
        f"put answered for protect configuration {first['ProtectConfigurationId']!r}"
    )
    assert first["DestinationPhoneNumber"] == _DEST, (
        f"put answered for number {first['DestinationPhoneNumber']!r}, expected {_DEST!r}"
    )
    assert first["Action"] == "ALLOW", f"put answered action {first['Action']!r}, expected ALLOW"

    replay = put("ALLOW", token)
    for key in ("ProtectConfigurationId", "DestinationPhoneNumber", "Action"):
        assert replay.get(key) == first.get(key), (
            f"replayed put answered {key}={replay.get(key)!r}, first put {first.get(key)!r}"
        )
    # The replay echoes the stored creation time at whole-second precision.
    assert _second(replay["CreatedTimestamp"]) == _second(first["CreatedTimestamp"]), (
        f"replayed put was created at {replay['CreatedTimestamp']!r}, "
        f"the first put at {first['CreatedTimestamp']!r}"
    )

    listed = _overrides(client, pc_id)
    mine = [o for o in listed if o["DestinationPhoneNumber"] == _DEST]
    assert len(mine) == 1, f"expected one override for the number after the replay, got {mine!r}"
    assert mine[0]["Action"] == "ALLOW", f"listed override action is {mine[0]['Action']!r}"
    assert _second(mine[0]["CreatedTimestamp"]) == _second(first["CreatedTimestamp"]), (
        f"listed override created at {mine[0]['CreatedTimestamp']!r}, "
        f"the first put at {first['CreatedTimestamp']!r}"
    )

    got = _refusal(lambda: put("BLOCK", token))
    assert got == ("ConflictException", "Token used for different request"), (
        f"reusing the token with another action answered {got!r}"
    )
    unchanged = [o for o in _overrides(client, pc_id) if o["DestinationPhoneNumber"] == _DEST]
    assert [o["Action"] for o in unchanged] == ["ALLOW"], (
        f"the refused put changed the override: {unchanged!r}"
    )

    fresh = put("BLOCK", str(uuid.uuid4()))
    assert fresh["Action"] == "BLOCK", f"put with a fresh token answered {fresh['Action']!r}"
    applied = [o for o in _overrides(client, pc_id) if o["DestinationPhoneNumber"] == _DEST]
    assert [o["Action"] for o in applied] == ["BLOCK"], (
        f"after a fresh-token put the number's overrides are {applied!r}, expected one BLOCK"
    )

    # Replaying the first ALLOW put now would flip the override back if the token were ignored.
    late = put("ALLOW", token)
    assert late.get("Action") == first["Action"], (
        f"a late replay of the first put answered action {late.get('Action')!r}, "
        f"the first put {first['Action']!r}"
    )
    kept = [o for o in _overrides(client, pc_id) if o["DestinationPhoneNumber"] == _DEST]
    assert [o["Action"] for o in kept] == ["BLOCK"], (
        f"a late replay of the first put rewrote the override: {kept!r}, expected one BLOCK"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
