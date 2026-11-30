"""cp-update-domain-advances-lastupdatedat-and-preserves-createdat."""

from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cp-update-domain-advances-lastupdatedat-and-preserves-createdat"
GROUP = "domain-config"
SERVICES = ["customer-profiles"]


def _make_domain(ctx, **kw) -> str:
    """A fresh domain under ctx.unique_name, with its delete registered immediately."""
    cp = ctx.client("customer-profiles")
    name = ctx.unique_name("sim2real-behav-cp-")
    kw.setdefault("DefaultExpirationDays", 366)
    cp.create_domain(DomainName=name, Tags={"sim2real:managed": "true"}, **kw)
    ctx.on_cleanup(lambda: cp.delete_domain(DomainName=name))
    return name


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """UpdateDomain rewrites the expiry, moves LastUpdatedAt forward and leaves CreatedAt
    untouched; an independent GetDomain afterward confirms both hold in persisted state.
    """
    cp = ctx.client("customer-profiles")
    domain = _make_domain(ctx, DefaultExpirationDays=366)
    before = cp.get_domain(DomainName=domain)

    updated = cp.update_domain(DomainName=domain, DefaultExpirationDays=500)
    assert updated["DefaultExpirationDays"] == 500, (
        f"UpdateDomain echoed DefaultExpirationDays {updated['DefaultExpirationDays']!r}, "
        f"expected 500"
    )
    assert updated["CreatedAt"] == before["CreatedAt"], (
        f"UpdateDomain moved CreatedAt from {before['CreatedAt']!r} to {updated['CreatedAt']!r}"
    )
    assert updated["LastUpdatedAt"] > before["LastUpdatedAt"], (
        f"UpdateDomain left LastUpdatedAt at {updated['LastUpdatedAt']!r}, not later than "
        f"{before['LastUpdatedAt']!r}"
    )

    after = cp.get_domain(DomainName=domain)
    assert after["DefaultExpirationDays"] == 500, (
        f"GetDomain still reports DefaultExpirationDays {after['DefaultExpirationDays']!r} after "
        f"an update to 500"
    )
    assert after["CreatedAt"] == before["CreatedAt"], (
        f"GetDomain reports CreatedAt {after['CreatedAt']!r} after the update, expected it "
        f"unchanged at {before['CreatedAt']!r}"
    )
    assert after["LastUpdatedAt"] == updated["LastUpdatedAt"], (
        f"GetDomain reports LastUpdatedAt {after['LastUpdatedAt']!r}, UpdateDomain said "
        f"{updated['LastUpdatedAt']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
