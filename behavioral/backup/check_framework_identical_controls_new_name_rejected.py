"""framework-identical-controls-new-name-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "framework-identical-controls-new-name-rejected"
GROUP = "audit-frameworks"
SERVICES = ["backup"]

_SETTLE_WAIT_S = 180.0


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a call that succeeds fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request was accepted but should have been refused: {result!r}")


def _retention_control(scope_value: str) -> list[dict]:
    return [{
        "ControlName": "BACKUP_PLAN_MIN_FREQUENCY_AND_MIN_RETENTION_CHECK",
        "ControlInputParameters": [
            {"ParameterName": "requiredRetentionDays", "ParameterValue": "35"},
            {"ParameterName": "requiredFrequencyUnit", "ParameterValue": "days"},
            {"ParameterName": "requiredFrequencyValue", "ParameterValue": "1"},
        ],
        "ControlScope": {"Tags": {"sim2real-scope": scope_value}},
    }]


def _remove(backup, names: list[str], budget_s: float) -> None:
    """Delete each framework once, after its deployment settles, then wait until none of them reads."""
    deadline = time.monotonic() + budget_s
    pending = list(names)
    sent: set[str] = set()
    while pending:
        for name in list(pending):
            try:
                status = backup.describe_framework(FrameworkName=name)["DeploymentStatus"]
                if name in sent or status.endswith("_IN_PROGRESS"):
                    continue
                backup.delete_framework(FrameworkName=name)
                sent.add(name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
                pending.remove(name)
        if pending and time.monotonic() > deadline:
            raise AssertionError(f"frameworks {pending!r} still read after their delete")
        if pending:
            time.sleep(2.0)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A framework is unique by its controls: a new name with the same controls and scope is refused
    and not created, while the same name with the control scoped differently is accepted.
    """
    backup = ctx.client("backup")
    left = ctx.time_left()
    budget_s = _SETTLE_WAIT_S if left is None else max(5.0, min(_SETTLE_WAIT_S, left / 4))

    original = ctx.unique_name("sim2real_fwdup_").replace("-", "_")
    backup.create_framework(
        FrameworkName=original,
        FrameworkControls=_retention_control(original),
        FrameworkTags={"sim2real": CHECK},
    )
    renamed = f"{original}_copy"
    # Covers the copy too, so a target that accepts it does not keep it.
    ctx.on_cleanup(lambda: _remove(backup, [original, renamed], budget_s))
    code, message = _refusal(lambda: backup.create_framework(
        FrameworkName=renamed,
        FrameworkControls=_retention_control(original),
        FrameworkTags={"sim2real": CHECK},
    ))
    expected = (
        f"A framework with these controls and configurations already exists in this account "
        f"{ctx.account}. To create new framework {renamed}, change the number or scope of the "
        f"controls."
    )
    assert (code, message) == ("AlreadyExistsException", expected), (
        f"identical controls under a new name were refused with {code!r}: {message!r}"
    )
    code, message = _refusal(lambda: backup.describe_framework(FrameworkName=renamed))
    assert (code, message) == (
        "ResourceNotFoundException", f"Framework {renamed} not found in account {ctx.account}."
    ), f"the refused framework reads back as {code!r}: {message!r}"

    accepted = backup.create_framework(
        FrameworkName=renamed,
        FrameworkControls=_retention_control(renamed),
        FrameworkTags={"sim2real": CHECK},
    )
    assert accepted["FrameworkName"] == renamed, f"the rescoped create returned {accepted!r}"
    described = backup.describe_framework(FrameworkName=renamed)
    scope = described["FrameworkControls"][0]["ControlScope"]["Tags"]
    assert scope == {"sim2real-scope": renamed}, f"the rescoped framework reads scope {scope!r}"
    first = backup.describe_framework(FrameworkName=original)
    first_scope = first["FrameworkControls"][0]["ControlScope"]["Tags"]
    assert first_scope == {"sim2real-scope": original}, (
        f"the original framework's scope changed to {first_scope!r}"
    )
    _remove(backup, [original, renamed], budget_s)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
