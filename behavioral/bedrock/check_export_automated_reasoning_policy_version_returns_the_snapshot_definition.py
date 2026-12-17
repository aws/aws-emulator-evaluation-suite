"""export-automated-reasoning-policy-version-returns-the-snapshot-definition."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "export-automated-reasoning-policy-version-returns-the-snapshot-definition"
GROUP = "versioning"
SERVICES = ["bedrock"]

_FIRST = {
    "version": "1",
    "types": [],
    "variables": [
        {"name": "isMember", "type": "BOOL", "description": "Whether the shopper holds a membership."},
        {"name": "discountPercent", "type": "INT", "description": "Discount granted, in percent."},
    ],
    "rules": [
        {"id": "AMEMBERRULE1", "expression": "(=> isMember (>= discountPercent 10))"},
    ],
}

_SECOND = {
    "version": "1",
    "types": [],
    "variables": _FIRST["variables"]
    + [{"name": "basketTotal", "type": "INT", "description": "Basket value before discount."}],
    "rules": [
        {"id": "AMEMBERRULE1", "expression": "(=> isMember (>= discountPercent 15))"},
        {"id": "BBASKETRULE2", "expression": "(=> (< basketTotal 20) (= discountPercent 0))"},
    ],
}


def _drop_on_not_found(undo):
    def _run() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return _run


def _shape(definition):
    """(format version, variable name -> type, rule id -> expression) of an exported definition."""
    return (
        definition["version"],
        {v["name"]: v["type"] for v in definition["variables"]},
        {r["id"]: r["expression"] for r in definition["rules"]},
    )


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Exporting a numbered policy version returns the definition as it was when the version was
    cut (format version, variables and their types, rule expressions), even after the draft changes.

    Reference: https://docs.aws.amazon.com/bedrock/latest/APIReference/API_ExportAutomatedReasoningPolicyVersion.html
    """
    bc = ctx.client("bedrock")
    created = bc.create_automated_reasoning_policy(
        name=ctx.unique_name("sim2real-arexport-"),
        description="sim2real policy whose versions are exported",
        policyDefinition=_FIRST,
        tags=[{"key": "sim2real", "value": CHECK}],
    )
    base_arn = created["policyArn"]
    ctx.on_cleanup(
        _drop_on_not_found(lambda: bc.delete_automated_reasoning_policy(policyArn=base_arn, force=True))
    )
    arn_shape = (
        rf"arn:aws[a-z-]*:bedrock:{re.escape(ctx.region)}:{ctx.account}"
        r":automated-reasoning-policy/[a-z0-9]{12}"
    )
    assert re.fullmatch(arn_shape, base_arn), (
        "the new policy's ARN is not an unversioned automated-reasoning-policy ARN of this Region and account"
    )

    cut = bc.create_automated_reasoning_policy_version(
        policyArn=base_arn, lastUpdatedDefinitionHash=created["definitionHash"]
    )
    version_arn = cut["policyArn"]
    assert cut["version"] == "1", f"the first version cut reported version {cut['version']!r}"
    assert version_arn == f"{base_arn}:1", (
        f"the version ARN is not the base ARN with ':1' appended (same base: "
        f"{version_arn.startswith(base_arn)!r})"
    )

    bc.update_automated_reasoning_policy(policyArn=base_arn, policyDefinition=_SECOND)

    first_shape = (
        "1",
        {"discountPercent": "INT", "isMember": "BOOL"},
        {"AMEMBERRULE1": "(=> isMember (>= discountPercent 10))"},
    )
    second_shape = (
        "1",
        {"basketTotal": "INT", "discountPercent": "INT", "isMember": "BOOL"},
        {
            "AMEMBERRULE1": "(=> isMember (>= discountPercent 15))",
            "BBASKETRULE2": "(=> (< basketTotal 20) (= discountPercent 0))",
        },
    )
    snapshot = _shape(bc.export_automated_reasoning_policy_version(policyArn=version_arn)["policyDefinition"])
    assert snapshot == first_shape, f"exporting version 1 returned {snapshot!r}, expected {first_shape!r}"
    draft = _shape(bc.export_automated_reasoning_policy_version(policyArn=base_arn)["policyDefinition"])
    assert draft == second_shape, f"exporting the draft returned {draft!r}, expected {second_shape!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
