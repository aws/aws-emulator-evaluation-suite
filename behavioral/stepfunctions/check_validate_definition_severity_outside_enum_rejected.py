"""validate-definition-severity-outside-enum-rejected."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "validate-definition-severity-outside-enum-rejected"
GROUP = "definition-validation"
SERVICES = ["stepfunctions"]

# Reading a variable no state assigns is a warning-level finding, not an error.
_UNASSIGNED_READ = json.dumps(
    {
        "QueryLanguage": "JSONata",
        "StartAt": "Emit",
        "States": {"Emit": {"Type": "Pass", "Output": "{% $neverSet %}", "End": True}},
    }
)


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an acceptance raises, quoting the response."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was accepted instead of refused: {result!r}")


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:negative-classes",
    "plane:control",
)
def run(ctx) -> None:
    """ValidateStateMachineDefinition accepts only ERROR and WARNING as severity, case-sensitively;
    WARNING surfaces a warning that ERROR filters out.
    """
    sfn = ctx.client("stepfunctions")

    warned = sfn.validate_state_machine_definition(
        definition=_UNASSIGNED_READ, type="STANDARD", severity="WARNING"
    )
    found = [(d["severity"], d["code"], d["location"]) for d in warned["diagnostics"]]
    assert warned["result"] == "OK", f"a warning-only definition validated as {warned['result']!r}"
    assert found == [("WARNING", "POSSIBLY_UNDEFINED_VARIABLE", "/States/Emit/Output")], (
        f"severity WARNING reported {found!r}"
    )

    strict = sfn.validate_state_machine_definition(
        definition=_UNASSIGNED_READ, type="STANDARD", severity="ERROR"
    )
    assert (strict["result"], strict["diagnostics"]) == ("OK", []), (
        f"severity ERROR returned {strict['result']!r} with {strict['diagnostics']!r}"
    )

    for severity in ("warning", "INFO"):
        got = _refusal(
            lambda s=severity: sfn.validate_state_machine_definition(
                definition=_UNASSIGNED_READ, type="STANDARD", severity=s
            )
        )
        expected = (
            "ValidationException",
            f"1 validation error detected: Value '{severity}' at 'severity' failed to satisfy "
            "constraint: Member must satisfy enum value set: [ERROR, WARNING]",
        )
        assert got == expected, f"severity {severity!r} was refused with {got!r}, expected {expected!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
