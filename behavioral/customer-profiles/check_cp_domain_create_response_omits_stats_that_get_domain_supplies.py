"""cp-domain-create-response-omits-stats-that-get-domain-supplies."""

from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cp-domain-create-response-omits-stats-that-get-domain-supplies"
GROUP = "domain-config"
SERVICES = ["customer-profiles"]


def _make_domain(ctx, **kw) -> str:
    """A fresh domain under ctx.unique_name, with its delete registered immediately."""
    cp = ctx.client("customer-profiles")
    name = ctx.unique_name("sim2real-behav-cp-")
    kw.setdefault("DefaultExpirationDays", 366)
    kw.setdefault("Tags", {"sim2real:managed": "true"})
    cp.create_domain(DomainName=name, **kw)
    ctx.on_cleanup(lambda: cp.delete_domain(DomainName=name))
    return name


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CreateDomain's response carries no Stats block; an immediate GetDomain on the same
    domain returns one with all four counters zeroed, and both calls agree on CreatedAt.
    """
    cp = ctx.client("customer-profiles")
    name = ctx.unique_name("sim2real-behav-cp-")
    created = cp.create_domain(
        DomainName=name, DefaultExpirationDays=366, Tags={"sim2real:managed": "true"}
    )
    ctx.on_cleanup(lambda: cp.delete_domain(DomainName=name))

    assert created["DomainName"] == name, (
        f"CreateDomain echoed DomainName {created['DomainName']!r}, expected {name!r}"
    )
    assert created["DefaultExpirationDays"] == 366, (
        f"CreateDomain echoed DefaultExpirationDays {created['DefaultExpirationDays']!r}, "
        f"expected 366"
    )
    assert "Stats" not in created, (
        f"CreateDomain returned a Stats block {created.get('Stats')!r}; real AWS omits it and "
        f"only GetDomain carries one"
    )
    assert created["CreatedAt"] == created["LastUpdatedAt"], (
        f"a just-created domain reports CreatedAt {created['CreatedAt']!r} != LastUpdatedAt "
        f"{created['LastUpdatedAt']!r}"
    )

    got = cp.get_domain(DomainName=name)
    assert got["Stats"] == {"ProfileCount": 0, "MeteringProfileCount": 0, "ObjectCount": 0,
                            "TotalSize": 0}, (
        f"GetDomain on an empty domain reports Stats {got['Stats']!r}, expected all four "
        f"counters present and zero"
    )
    assert got["CreatedAt"] == created["CreatedAt"], (
        f"GetDomain reports CreatedAt {got['CreatedAt']!r}, CreateDomain said "
        f"{created['CreatedAt']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
