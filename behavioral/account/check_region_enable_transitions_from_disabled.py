"""region-enable-transitions-from-disabled."""
from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "region-enable-transitions-from-disabled"
GROUP = "state"
SERVICES = ["account"]


# sweep:never — enables a real opt-in AWS Region on the account. Region state is account-level
# and its disable path is slow and separately gated, so this is not something a sweep should
# flip. Run by hand from an account whose region set you control.
@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:representation", "plane:control", "sweep:never")
def run(ctx) -> None:
    """EnableRegion on a DISABLED opt-in Region moves its RegionOptStatus off DISABLED, to ENABLING or
    ENABLED, per the documented asynchronous opt-in state machine."""
    account = ctx.client("account")
    region_name = "eu-south-2"  # Europe (Spain) -- disabled by default, opt-in region

    status = account.get_region_opt_status(RegionName=region_name)["RegionOptStatus"]
    if status != "DISABLED":
        raise AssertionError(
            f"{region_name} is currently {status}, not DISABLED -- cannot exercise the "
            "DISABLED->ENABLING/ENABLED transition without first waiting out a multi-hour "
            "disable window from a prior run."
        )

    account.enable_region(RegionName=region_name)

    def _probe():
        return account.get_region_opt_status(RegionName=region_name)["RegionOptStatus"]

    deadline = time.monotonic() + 60.0
    observed = status
    while time.monotonic() < deadline:
        observed = _probe()
        if observed != "DISABLED":
            break
        time.sleep(2.0)

    assert observed in {"ENABLING", "ENABLED"}, (
        f"expected {region_name} to leave DISABLED after EnableRegion, still {observed}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
