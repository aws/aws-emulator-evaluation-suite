"""domain-prices-match-tld-standard-prices."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "domain-prices-match-tld-standard-prices"
GROUP = "pricing"
SERVICES = ["route53domains"]

_CATEGORIES = (
    "RegistrationPrice",
    "TransferPrice",
    "RenewalPrice",
    "ChangeOwnershipPrice",
    "RestorationPrice",
)


def _amounts(entry: dict) -> dict:
    """Each price category of ``entry`` as (Price, Currency)."""
    missing = [c for c in _CATEGORIES if c not in entry]
    assert not missing, f"price entry for {entry.get('Name')!r} lacks {missing!r}: {entry!r}"
    return {c: (entry[c]["Price"], entry[c]["Currency"]) for c in _CATEGORIES}


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A standard-priced domain is quoted by GetDomainPrices at its TLD's ListPrices rates in
    every category, marked STANDARD, and CheckDomainAvailability quotes the same registration.

    Reference: https://docs.aws.amazon.com/Route53/latest/APIReference/API_domains_GetDomainPrices.html
    """
    # Route 53 Domains is served only from us-east-1.
    r53d = ctx.client("route53domains", region="us-east-1")
    label = ctx.unique_name("sim2real-behav-r53d-price-").lower()

    for tld in ("com", "net"):
        domain = f"{label}.{tld}"
        tld_prices = r53d.list_prices(Tld=tld)["Prices"]
        assert [p["Name"] for p in tld_prices] == [tld], (
            f"ListPrices(Tld={tld!r}) returned entries {[p['Name'] for p in tld_prices]!r}"
        )
        standard = _amounts(tld_prices[0])

        quoted = r53d.get_domain_prices(DomainName=domain)["DomainPrice"]
        assert quoted["Name"] == domain, (
            f"GetDomainPrices named the quote {quoted['Name']!r}, expected {domain!r}"
        )
        assert _amounts(quoted) == standard, (
            f"{domain}: GetDomainPrices quoted {_amounts(quoted)!r}, "
            f"but ListPrices lists {standard!r} for .{tld}"
        )
        types = {c: quoted[c].get("PriceType") for c in _CATEGORIES}
        assert set(types.values()) == {"STANDARD"}, (
            f"{domain}: price types were {types!r}, expected STANDARD in every category"
        )

        check = r53d.check_domain_availability(DomainName=domain)
        assert check["Availability"] == "AVAILABLE", (
            f"{domain}: availability was {check['Availability']!r}, expected AVAILABLE"
        )
        offered = (check["Price"]["Price"], check["Price"]["Currency"])
        assert offered == standard["RegistrationPrice"], (
            f"{domain}: CheckDomainAvailability offered {offered!r}, "
            f"but the registration price is {standard['RegistrationPrice']!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
