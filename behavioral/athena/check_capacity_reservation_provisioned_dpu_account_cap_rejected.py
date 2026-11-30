"""capacity-reservation-provisioned-dpu-account-cap-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "capacity-reservation-provisioned-dpu-account-cap-rejected"
GROUP = "fixed-quota"
SERVICES = ["athena"]

# The account-wide "Provisioned DPU" quota is fixed and not adjustable (AWS General Reference,
# Amazon Athena endpoints and quotas); no TargetDpus this far past it can ever be accepted.
_WAY_OVER_THE_ACCOUNT_CAP = 1_000_000

_OVER_CAP = (
    "InvalidRequestException",
    # external-identity: the mailbox here is AWS's own support address, verbatim in the
    # exact error message Athena returns for this refusal; it names no third party.
    "Exceeded the maximum number of active Data Processing Units (DPUs) allowed. "
    "If you require more DPUs for your use case, please reach out to athena-feedback@amazon.com.",
)


def _error(fn):
    """Call fn(); return its botocore (Code, Message). An unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"]
    raise AssertionError(f"expected a ClientError, but the call succeeded and returned {result!r}")


def _poll_status(athena, name: str, target: set[str], timeout_s: float = 300.0, interval_s: float = 10.0) -> str:
    deadline = time.monotonic() + timeout_s
    status = None
    while time.monotonic() < deadline:
        status = athena.get_capacity_reservation(Name=name)["CapacityReservation"]["Status"]
        if status in target:
            return status
        time.sleep(interval_s)
    raise AssertionError(f"status never reached {target!r} within {timeout_s}s, last was {status!r}")


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A CreateCapacityReservation under the account's fixed, non-adjustable Provisioned DPU cap
    succeeds, and one far past it is rejected synchronously with no reservation created."""
    athena = ctx.client("athena")

    # Positive control: a small, clearly-under-the-cap request succeeds and reaches ACTIVE.
    name = ctx.unique_name("sim2real-athena-capres-")
    athena.create_capacity_reservation(Name=name, TargetDpus=4, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(lambda: _teardown_reservation(athena, name))
    status = _poll_status(athena, name, {"ACTIVE", "FAILED"})
    assert status == "ACTIVE", f"a 4-DPU reservation entered {status!r} instead of ACTIVE"
    reservation = athena.get_capacity_reservation(Name=name)["CapacityReservation"]
    assert reservation["TargetDpus"] == 4, f"expected TargetDpus=4, got {reservation['TargetDpus']!r}"

    # A request far past the fixed, non-adjustable account cap is rejected synchronously.
    over_name = ctx.unique_name("sim2real-athena-capres-overcap-")
    refusal = _error(
        lambda: athena.create_capacity_reservation(Name=over_name, TargetDpus=_WAY_OVER_THE_ACCOUNT_CAP)
    )
    assert refusal == _OVER_CAP, f"expected {_OVER_CAP!r}, got {refusal!r}"

    # The refused request created nothing.
    not_found = _error(lambda: athena.get_capacity_reservation(Name=over_name))
    assert not_found == ("InvalidRequestException", f"Reservation with name {over_name} not found."), (
        f"expected the over-cap request to leave no reservation, got {not_found!r}"
    )


def _teardown_reservation(athena, name: str) -> None:
    try:
        status = athena.get_capacity_reservation(Name=name)["CapacityReservation"]["Status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidRequestException":
            return
        raise
    if status not in ("CANCELLED", "CANCELLING"):
        try:
            athena.cancel_capacity_reservation(Name=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidRequestException":
                raise
    deadline = time.monotonic() + 180.0
    while time.monotonic() < deadline:
        try:
            status = athena.get_capacity_reservation(Name=name)["CapacityReservation"]["Status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "InvalidRequestException":
                return
            raise
        if status == "CANCELLED":
            break
        time.sleep(5)
    else:
        raise AssertionError(f"reservation {name} never reached CANCELLED before teardown's deadline")
    try:
        athena.delete_capacity_reservation(Name=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidRequestException":
            raise


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
