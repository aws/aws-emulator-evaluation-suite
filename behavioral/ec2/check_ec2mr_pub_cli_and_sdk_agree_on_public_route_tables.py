"""ec2mr-pub-cli-and-sdk-agree-on-public-route-tables."""

from __future__ import annotations

import json
import subprocess

from behavioral_harness import tags
from fidelity_tests_runner import require_tools

CHECK = "ec2mr-pub-cli-and-sdk-agree-on-public-route-tables"
GROUP = "public-subnet-derivation-routes"
SERVICES = ["ec2"]

# The three regions this multi-region check family is scoped to, not an incidental hardcode.
_REGIONS = ("us-east-1", "us-west-1", "us-west-2")


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """The CLI and the SDK derive identical public route-table sets, directly and via --query.

    A body missing GatewayId would change the CLI's JMESPath projection but not the SDK's set.
    Checked in all three scenario regions.
    """
    require_tools("aws")
    for region in _REGIONS:
        ec2 = ctx.client("ec2", region=region)
        sdk = {t["RouteTableId"] for page in
               ec2.get_paginator("describe_route_tables").paginate()
               for t in page["RouteTables"] if _is_public(t)}
        assert sdk, (
            f"{region!r} derived no public route table via the SDK; every scenario region's default "
            f"VPC is expected to carry 0.0.0.0/0 -> igw-*"
        )

        # env=ctx.subprocess_env() is not optional: it mirrors the runner's credentials in and strips
        # AWS_PROFILE / AWS_ENDPOINT_URL*. A bare subprocess.run(["aws", ...]) runs against the
        # ambient MANAGEMENT-account principal and would silently answer about the wrong account.
        raw = _aws(ctx, ["ec2", "describe-route-tables", "--region", region,
                         "--output", "json"])
        cli_all = json.loads(raw)["RouteTables"]
        cli = {t["RouteTableId"] for t in cli_all if _is_public(t)}
        assert cli == sdk, (
            f"{region!r}: the CLI derived public route tables {sorted(cli)!r}, the SDK derived "
            f"{sorted(sdk)!r} over the same estate"
        )

        # The same answer again through the CLI's own JMESPath, which is how a real caller writes it.
        # A body whose GatewayId is absent rather than present-and-'local' changes this projection
        # while leaving the raw JSON above superficially plausible.
        queried = _aws(ctx, [
            "ec2", "describe-route-tables", "--region", region,
            "--query", "RouteTables[?Routes[?DestinationCidrBlock=='0.0.0.0/0' && "
                       "starts_with(GatewayId, 'igw-')]].RouteTableId",
            "--output", "json"])
        assert set(json.loads(queried)) == sdk, (
            f"{region!r}: the CLI --query projection returned {sorted(json.loads(queried))!r}, the "
            f"SDK derived {sorted(sdk)!r}"
        )


# ===== helpers =====
def _aws(ctx, args: list[str]) -> str:
    r = subprocess.run(["aws", *args], env=ctx.subprocess_env(), capture_output=True,
                       text=True, timeout=120)
    assert r.returncode == 0, f"aws {' '.join(args)} failed rc={r.returncode}: {r.stderr[-400:]}"
    return r.stdout


def _is_public(table: dict) -> bool:
    return any(r.get("DestinationCidrBlock") == "0.0.0.0/0"
               and str(r.get("GatewayId", "")).startswith("igw-")
               for r in table.get("Routes") or [])


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
