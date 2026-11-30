"""deleted-route-calculator-rejects-route-matrix."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deleted-route-calculator-rejects-route-matrix"
GROUP = "routing"
SERVICES = ["location"]

_ORIGINS = [[-122.3321, 47.6062]]
_TARGETS = [[-122.3128, 47.6253], [-122.3493, 47.6205]]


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


def _error(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _matrix(loc, calculator: str) -> dict:
    return loc.calculate_route_matrix(
        CalculatorName=calculator,
        DeparturePositions=_ORIGINS,
        DestinationPositions=_TARGETS,
        DistanceUnit="Kilometers",
    )


def _assert_full_matrix(answer: dict, label: str) -> None:
    rows = answer["RouteMatrix"]
    assert len(rows) == 1 and len(rows[0]) == 2, f"{label}: matrix shape was {rows!r}, want 1x2"
    for cell in rows[0]:
        assert "Error" not in cell and cell["Distance"] > 0, f"{label}: cell was {cell!r}"
    summary = answer["Summary"]
    assert (summary["RouteCount"], summary["ErrorCount"]) == (2, 0), (
        f"{label}: summary counts were {summary!r}, want 2 routes and no errors"
    )


def _own_calculators(loc, names: set[str]) -> set[str]:
    found = set()
    for page in loc.get_paginator("list_route_calculators").paginate():
        found |= {c["CalculatorName"] for c in page["Entries"] if c["CalculatorName"] in names}
    return found


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """Once a route calculator is deleted its matrix requests converge to ResourceNotFoundException
    naming it, while a sibling calculator with the same data source keeps answering the same matrix.
    """
    loc = ctx.client("location")
    doomed = ctx.unique_name("sim2real-behav-rcalc-")
    sibling = ctx.unique_name("sim2real-behav-rcalc-")

    for name in (sibling, doomed):
        loc.create_route_calculator(
            CalculatorName=name, DataSource="Esri", Tags={"sim2real": CHECK}
        )
        ctx.on_cleanup(_teardown(
            lambda n=name: loc.delete_route_calculator(CalculatorName=n),
            "ResourceNotFoundException",
        ))

    _assert_full_matrix(_matrix(loc, doomed), "calculator before its delete")
    _assert_full_matrix(_matrix(loc, sibling), "sibling calculator before the delete")

    loc.delete_route_calculator(CalculatorName=doomed)

    # Deletion reaches the routing plane after the control plane; poll the refusal itself.
    refusal = None
    for _ in range(25):
        try:
            _matrix(loc, doomed)
        except ClientError as exc:
            refusal = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
            break
        left = ctx.time_left()
        if left is not None and left < 30:
            break
        time.sleep(2)
    assert refusal == (
        "ResourceNotFoundException", f"Route calculator not found: {doomed}."
    ), f"matrix on the deleted calculator answered {refusal!r} (None: still served)"

    code, msg = _error(lambda: loc.describe_route_calculator(CalculatorName=doomed))
    assert (code, msg) == ("ResourceNotFoundException", f"Route calculator not found: {doomed}."), (
        f"describing the deleted calculator gave {code!r}: {msg!r}"
    )
    listed = _own_calculators(loc, {doomed, sibling})
    for _ in range(10):
        if listed == {sibling}:
            break
        time.sleep(2)
        listed = _own_calculators(loc, {doomed, sibling})
    assert listed == {sibling}, f"own calculators listed after the delete: {sorted(listed)!r}"

    _assert_full_matrix(_matrix(loc, sibling), "sibling calculator after the delete")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
