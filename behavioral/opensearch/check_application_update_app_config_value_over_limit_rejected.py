"""application-update-app-config-value-over-limit-rejected."""
from __future__ import annotations

import time

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "application-update-app-config-value-over-limit-rejected"
GROUP = "rejection"
SERVICES = ["opensearch"]

_USERS = "opensearchDashboards.dashboardAdmin.users"
_VALUE_MAX = 4096


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; a success raises, naming the response."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the update to be refused, it returned {got!r}")


def _users_value(osc, app_id: str, want: str, budget_s: float) -> str:
    """GetApplication until it is ACTIVE with the users value ``want``; raises with the last read."""
    deadline = time.monotonic() + budget_s
    seen = None
    while True:
        app = osc.get_application(id=app_id)
        values = [c["value"] for c in app.get("appConfigs") or [] if c["key"] == _USERS]
        seen = (app.get("status"), [len(v) for v in values])
        if app.get("status") == "ACTIVE" and values == [want]:
            return values[0]
        if time.monotonic() > deadline:
            raise AssertionError(
                f"expected ACTIVE with one users value of {len(want)} chars, last (status, lengths) "
                f"{seen!r}"
            )
        time.sleep(2)


def _drop_application(osc, app_id: str) -> None:
    try:
        osc.delete_application(id=app_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An appConfigs value one character over its 4096 limit is refused with ValidationException
    and the stored value is untouched; a value of exactly 4096 characters is then accepted.
    """
    osc = ctx.client("opensearch")
    name = ctx.unique_name("sim2real-")
    original = f"arn:aws:iam::{ctx.account}:user/{name}"
    budget_s = min(600.0, (ctx.time_left() or 900.0) / 4)

    created = osc.create_application(
        name=name,
        appConfigs=[{"key": _USERS, "value": original}],
        tagList=[{"Key": "sim2real", "Value": CHECK}],
    )
    app_id = created["id"]
    ctx.on_cleanup(lambda: _drop_application(osc, app_id))
    _users_value(osc, app_id, original, budget_s)

    too_long = "u" * (_VALUE_MAX + 1)
    got = _refusal(
        lambda: osc.update_application(id=app_id, appConfigs=[{"key": _USERS, "value": too_long}])
    )
    # The refusal echoes the submitted value; it is folded to a placeholder so the
    # graded text is the member path and its bound, compared exactly.
    code, message = got
    folded = message.replace(too_long, "<submitted value>")
    assert (code, folded) == (
        "ValidationException",
        "1 validation error detected: Value '<submitted value>' at 'appConfigs.1.member.value' "
        f"failed to satisfy constraint: Member must have length less than or equal to {_VALUE_MAX}",
    ), f"a {len(too_long)}-char appConfigs value was answered with {(code, folded)!r}"

    kept = _users_value(osc, app_id, original, budget_s)
    assert kept == original, f"the refused update changed the stored value to {len(kept)} chars"

    at_limit = "u" * _VALUE_MAX
    osc.update_application(id=app_id, appConfigs=[{"key": _USERS, "value": at_limit}])
    stored = _users_value(osc, app_id, at_limit, budget_s)
    assert stored == at_limit, f"a {_VALUE_MAX}-char value read back as {len(stored)} chars"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
