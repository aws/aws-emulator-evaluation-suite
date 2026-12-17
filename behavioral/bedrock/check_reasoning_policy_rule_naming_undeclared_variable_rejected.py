"""reasoning-policy-rule-naming-undeclared-variable-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "reasoning-policy-rule-naming-undeclared-variable-rejected"
GROUP = "validation"
SERVICES = ["bedrock"]

_RULE_ID = "GATE00000001"

_VARIABLES = [
    {"name": "ticketScanned", "type": "BOOL", "description": "The visitor's ticket was scanned."},
    {"name": "mayEnter", "type": "BOOL", "description": "The visitor may enter the venue."},
]


def _definition(expression: str) -> dict:
    """A two-variable definition holding one rule with ``expression``."""
    return {
        "version": "1.0",
        "types": [],
        "variables": _VARIABLES,
        "rules": [{"id": _RULE_ID, "expression": expression}],
    }


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _named(br, name: str) -> list:
    """ARNs of every listed policy carrying ``name``."""
    found, kwargs = [], {"maxResults": 100}
    while True:
        page = br.list_automated_reasoning_policies(**kwargs)
        found += [p["policyArn"] for p in page["automatedReasoningPolicySummaries"] if p["name"] == name]
        if not page.get("nextToken"):
            return found
        kwargs["nextToken"] = page["nextToken"]


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateAutomatedReasoningPolicy refuses a definition whose rule names a variable it does not
    declare and creates no policy, while the same rule over declared variables is accepted.
    """
    br = ctx.client("bedrock")
    marker = [{"key": "sim2real", "value": CHECK}]
    delete = lambda a: br.delete_automated_reasoning_policy(policyArn=a, force=True)  # noqa: E731

    control_name = ctx.unique_name("sim2real-arvar-ok-")
    control = br.create_automated_reasoning_policy(
        name=control_name, policyDefinition=_definition("(=> ticketScanned mayEnter)"), tags=marker
    )
    ctx.on_cleanup(_teardown(lambda a=control["policyArn"]: delete(a), "ResourceNotFoundException"))
    read = br.get_automated_reasoning_policy(policyArn=control["policyArn"])
    assert read["definitionHash"] == control["definitionHash"], "the accepted policy reads another definition hash"

    refused_name = ctx.unique_name("sim2real-arvar-bad-")
    try:
        made = br.create_automated_reasoning_policy(
            name=refused_name, policyDefinition=_definition("(=> wristbandWorn mayEnter)"), tags=marker
        )
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    else:
        ctx.on_cleanup(_teardown(lambda a=made["policyArn"]: delete(a), "ResourceNotFoundException"))
        raise AssertionError("a rule naming an undeclared variable was accepted and created a policy")
    expected = (
        "ValidationException",
        f'Rule "{_RULE_ID}" uses a name that is not defined or does not evaluate to a boolean value.',
    )
    assert got == expected, f"a rule naming an undeclared variable: expected {expected!r}, got {got!r}"

    assert _named(br, refused_name) == [], "the refused definition left a policy under its name"
    assert _named(br, control_name) == [control["policyArn"]], "the accepted policy is not listed once"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
