"""update-rule-template-group-description-over-1024-chars-rejected."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'update-rule-template-group-description-over-1024-chars-rejected'
GROUP = 'workflow-monitor'
SERVICES = ['medialive']

_USER_ID = re.compile(r"[0-9]{7}")


def _gone_ok(undo):
    """Cleanup that treats only NotFoundException as already deleted."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFoundException":
                raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises instead, quoting the answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the update to be refused, but it returned {answer.get('Description')!r:.80}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """UpdateEventBridgeRuleTemplateGroup replaces a group's description with one of up to 1024
    characters, keeping its id, name and ARN, and refuses 1025 characters, leaving the stored one.
    """
    ml = ctx.client("medialive")
    name = ctx.unique_name("sim2real-ebupd-")
    group = ml.create_event_bridge_rule_template_group(
        Name=name, Description="first description", Tags={"sim2real": CHECK}
    )
    gid = group["Id"]
    ctx.on_cleanup(_gone_ok(lambda g=gid: ml.delete_event_bridge_rule_template_group(Identifier=g)))
    assert _USER_ID.fullmatch(gid), f"group id {gid!r} is not seven digits"
    arn_shape = rf"arn:aws[a-z-]*:medialive:{ctx.region}:{ctx.account}:eventbridge-rule-template-group:{gid}"
    assert re.fullmatch(arn_shape, group["Arn"]), f"group ARN has an unexpected shape: {group['Arn']!r}"

    at_limit = ("rule group for channel alerts " * 40)[:1024]
    updated = ml.update_event_bridge_rule_template_group(Identifier=gid, Description=at_limit)
    assert updated["Description"] == at_limit, (
        f"the update echoed a {len(updated.get('Description', ''))}-character description, expected 1024"
    )
    assert updated["Id"] == gid, "the update answered with a different group id"
    assert updated["Name"] == name, f"the update answered with name {updated['Name']!r}, expected the created name"
    assert updated["Arn"] == group["Arn"], "the update answered with a different ARN"
    assert updated.get("Tags") == {"sim2real": CHECK}, f"the update answered with tags {updated.get('Tags')!r}"
    assert updated["ModifiedAt"] >= group["CreatedAt"], "ModifiedAt precedes the group's CreatedAt"

    stored = ml.get_event_bridge_rule_template_group(Identifier=gid)
    assert stored["Description"] == at_limit, (
        f"a read after the update holds a {len(stored.get('Description', ''))}-character description, expected 1024"
    )

    too_long = at_limit + "x"
    got = _refusal(lambda: ml.update_event_bridge_rule_template_group(Identifier=gid, Description=too_long))
    expected = (
        "ValidationException",
        f"1 validation error detected: Value '{too_long}' at 'description' failed to satisfy "
        "constraint: Member must have length less than or equal to 1024",
    )
    assert got == expected, f"a 1025-character description gave {got[0]!r}: {got[1][-120:]!r}"

    after = ml.get_event_bridge_rule_template_group(Identifier=gid)
    assert after["Description"] == at_limit, "the refused update changed the stored description"
    assert after["Name"] == name, f"the refused update left name {after['Name']!r}"

    restored = ml.update_event_bridge_rule_template_group(Identifier=gid, Description="final description")
    assert restored["Description"] == "final description", f"a later valid update echoed {restored['Description']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
