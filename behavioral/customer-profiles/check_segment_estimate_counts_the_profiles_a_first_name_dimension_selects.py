"""segment-estimate-counts-the-profiles-a-first-name-dimension-selects."""

from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "segment-estimate-counts-the-profiles-a-first-name-dimension-selects"
GROUP = "segment-estimates"
SERVICES = ["customer-profiles"]

_ESTIMATE_ID = re.compile(r"^[0-9a-f]+$")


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


def _first_name_query(dimension_type: str, value: str) -> dict:
    return {
        "Include": "ALL",
        "Groups": [
            {
                "Type": "ALL",
                "Dimensions": [
                    {
                        "ProfileAttributes": {
                            "FirstName": {"DimensionType": dimension_type, "Values": [value]}
                        }
                    }
                ],
            }
        ],
    }


def _finished_estimate(cp, domain: str, query: dict, budget_s: float) -> dict:
    """Start one estimate, check what CreateSegmentEstimate returned, poll it to a terminal Status."""
    started = cp.create_segment_estimate(DomainName=domain, SegmentQuery=query)
    estimate_id = started.get("EstimateId")
    assert isinstance(estimate_id, str) and _ESTIMATE_ID.match(estimate_id), (
        f"CreateSegmentEstimate returned EstimateId {estimate_id!r}, expected lowercase hex"
    )
    assert started.get("DomainName") == domain, (
        f"CreateSegmentEstimate echoed DomainName {started.get('DomainName')!r}, not {domain!r}"
    )
    deadline = time.monotonic() + budget_s
    while True:
        got = cp.get_segment_estimate(DomainName=domain, EstimateId=estimate_id)
        if got.get("Status") == "SUCCEEDED":
            break
        assert got.get("Status") != "FAILED", f"the estimate failed: {got!r}"
        if time.monotonic() > deadline:
            raise AssertionError(f"estimate still {got.get('Status')!r} after {budget_s:.0f}s")
        time.sleep(2)
    assert got.get("EstimateId") == estimate_id, (
        f"GetSegmentEstimate reports EstimateId {got.get('EstimateId')!r}, not the id it was asked for"
    )
    assert got.get("DomainName") == domain, (
        f"GetSegmentEstimate reports DomainName {got.get('DomainName')!r}, not {domain!r}"
    )
    return got


def _converged_count(cp, domain: str, query: dict, want: int, budget_s: float) -> int:
    """Re-run the estimate (at most 8 times) until it counts ``want`` profiles; newly written
    profiles may reach the segment store a little after CreateProfile returns."""
    deadline = time.monotonic() + budget_s
    counts: list[str] = []
    for attempt in range(8):
        got = _finished_estimate(cp, domain, query, max(30.0, deadline - time.monotonic()))
        counts.append(got.get("Estimate"))
        if got.get("Estimate") == str(want):
            return want
        if time.monotonic() > deadline:
            break
        time.sleep(min(2 * 2 ** attempt, 20))
    raise AssertionError(f"the estimate never counted {want} profile(s); it counted {counts!r}")


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A segment estimate counts the domain's profiles a FirstName dimension selects: an
    INCLUSIVE value counts its matches and EXCLUSIVE counts the rest of the profiles written.

    Reference: https://docs.aws.amazon.com/customerprofiles/latest/APIReference/API_CreateSegmentEstimate.html
    Reference: https://docs.aws.amazon.com/customerprofiles/latest/APIReference/API_GetSegmentEstimate.html
    """
    cp = ctx.client("customer-profiles")
    domain = ctx.unique_name("sim2real-cpest-")
    cp.create_domain(
        DomainName=domain, DefaultExpirationDays=30, Tags={"sim2real": CHECK}
    )
    ctx.on_cleanup(
        _teardown(lambda: cp.delete_domain(DomainName=domain), "ResourceNotFoundException")
    )

    people = [("Jane", "Doe"), ("Jane", "Doe"), ("Mary", "Major")]
    for first, last in people:
        made = cp.create_profile(DomainName=domain, FirstName=first, LastName=last)
        assert re.match(r"^[0-9a-f]{32}$", made.get("ProfileId", "")), (
            f"CreateProfile returned ProfileId {made.get('ProfileId')!r}, expected 32 hex digits"
        )

    budget = max(120.0, ctx.time_left() / 3)
    jane = sum(1 for first, _ in people if first == "Jane")
    counted = _converged_count(cp, domain, _first_name_query("INCLUSIVE", "Jane"), jane, budget)
    assert counted == 2, f"INCLUSIVE Jane counted {counted}, the domain holds 2 such profiles"

    rest = len(people) - jane
    others = _converged_count(cp, domain, _first_name_query("EXCLUSIVE", "Jane"), rest, budget)
    assert others == 1, f"EXCLUSIVE Jane counted {others}, the domain holds 1 other profile"

    nobody = _finished_estimate(cp, domain, _first_name_query("INCLUSIVE", "Richard"), budget)
    assert nobody.get("Estimate") == "0", (
        f"a FirstName no profile carries was estimated at {nobody.get('Estimate')!r}, expected '0'"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
