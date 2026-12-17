"""reasoning-policy-variable-of-undeclared-custom-type-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "reasoning-policy-variable-of-undeclared-custom-type-rejected"
GROUP = "validation"
SERVICES = ["bedrock"]

_ZONE_VARIABLE = "ticketZone"

_ZONE_TYPE = {
    "name": "FareZone",
    "description": "The zone a transit fare covers.",
    "values": [
        {"value": "INNER", "description": "The inner city zone."},
        {"value": "OUTER", "description": "The suburban zone."},
    ],
}


def _definition(types: list) -> dict:
    """A fare definition whose ``ticketZone`` variable is typed FareZone, declaring ``types``."""
    return {
        "version": "1.0",
        "types": types,
        "variables": [
            {"name": _ZONE_VARIABLE, "type": "FareZone", "description": "The zone printed on the ticket."},
            {"name": "surchargeDue", "type": "BOOL", "description": "A zone surcharge is due."},
        ],
        "rules": [{"id": "FARE00000001", "expression": "(=> (= ticketZone OUTER) surchargeDue)"}],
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


def _listed_arns(br, name: str) -> list:
    """Policy ARNs the account listing shows under ``name``."""
    arns, kwargs = [], {"maxResults": 100}
    while True:
        page = br.list_automated_reasoning_policies(**kwargs)
        arns.extend(s["policyArn"] for s in page["automatedReasoningPolicySummaries"] if s["name"] == name)
        token = page.get("nextToken")
        if not token:
            return arns
        kwargs["nextToken"] = token


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateAutomatedReasoningPolicy refuses a variable typed by a custom type the definition never
    declares and creates no policy; declaring that enum type makes the same definition acceptable.
    """
    br = ctx.client("bedrock")
    marker = [{"key": "sim2real", "value": CHECK}]

    def forget(arn: str):
        return _teardown(
            lambda: br.delete_automated_reasoning_policy(policyArn=arn, force=True),
            "ResourceNotFoundException",
        )

    declared_name = ctx.unique_name("sim2real-artype-ok-")
    declared = br.create_automated_reasoning_policy(
        name=declared_name, policyDefinition=_definition([_ZONE_TYPE]), tags=marker
    )
    ctx.on_cleanup(forget(declared["policyArn"]))
    exported = br.get_automated_reasoning_policy(policyArn=declared["policyArn"])
    assert exported["definitionHash"] == declared["definitionHash"], "the declared-type policy reads another hash"

    missing_name = ctx.unique_name("sim2real-artype-bad-")
    try:
        leaked = br.create_automated_reasoning_policy(
            name=missing_name, policyDefinition=_definition([]), tags=marker
        )
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    else:
        ctx.on_cleanup(forget(leaked["policyArn"]))
        raise AssertionError("a variable of an undeclared custom type was accepted and created a policy")
    expected = ("ValidationException", f'Variable "{_ZONE_VARIABLE}" uses a type that is not defined.')
    assert got == expected, f"a variable of an undeclared type: expected {expected!r}, got {got!r}"

    assert _listed_arns(br, missing_name) == [], "the refused definition left a policy under its name"
    assert _listed_arns(br, declared_name) == [declared["policyArn"]], "the declared-type policy is not listed once"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
