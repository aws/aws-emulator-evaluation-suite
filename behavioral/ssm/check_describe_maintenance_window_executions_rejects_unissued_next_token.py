"""describe-maintenance-window-executions-rejects-unissued-next-token."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-maintenance-window-executions-rejects-unissued-next-token"
GROUP = "pagination"
SERVICES = ["ssm"]

_FORGED = "sim2real-window-cursor-never-issued"


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises, naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code", ""), err.get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _drop_window(ssm, window_id: str) -> None:
    try:
        ssm.delete_maintenance_window(WindowId=window_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "DoesNotExistException":
            raise


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Listing a maintenance window's executions with a NextToken the service never issued
    is refused, while the same listing without the token answers an empty history.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/APIReference/API_DescribeMaintenanceWindowExecutions.html
    """
    ssm = ctx.client("ssm")
    name = ctx.unique_name("sim2real-mwpage-")

    window_id = ssm.create_maintenance_window(
        Name=name, Schedule="cron(0 4 ? * SUN *)", Duration=1, Cutoff=0,
        AllowUnassociatedTargets=False, Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["WindowId"]
    ctx.on_cleanup(lambda w=window_id: _drop_window(ssm, w))
    # Disabled, so the window never opens and its execution history stays empty.
    ssm.update_maintenance_window(WindowId=window_id, Enabled=False)

    first = ssm.describe_maintenance_window_executions(WindowId=window_id, MaxResults=10)
    assert first["WindowExecutions"] == [] and not first.get("NextToken"), (
        f"a never-opened window listed {first['WindowExecutions']!r} "
        f"with NextToken present={bool(first.get('NextToken'))}"
    )

    got = _refusal(lambda: ssm.describe_maintenance_window_executions(
        WindowId=window_id, MaxResults=10, NextToken=_FORGED))
    # The refusal is a ValidationException carrying an empty message.
    assert got == ("ValidationException", ""), (
        f"an unissued NextToken gave {got!r}"
    )

    window = ssm.get_maintenance_window(WindowId=window_id)
    assert (window["Name"], window["Enabled"]) == (name, False), (
        f"window read back as name match={window['Name'] == name} enabled={window['Enabled']!r}"
    )
    again = ssm.describe_maintenance_window_executions(WindowId=window_id, MaxResults=10)
    assert again["WindowExecutions"] == [], (
        f"after the refusal the history listed {again['WindowExecutions']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
