"""domain-prices-for-unpriceable-names-rejected."""

from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "domain-prices-for-unpriceable-names-rejected"
GROUP = "pricing"
SERVICES = ["route53domains"]

_UNSUPPORTED = "zzinvalidtld"


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` raises; a success raises with what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the request to be refused, but it succeeded: {result!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """GetDomainPrices refuses a bare TLD and a name under an unsupported TLD, while the same
    label under a supported TLD gets one quote, under its lower-case name, whether the
    request writes it lower-case or upper-case.

    Reference: https://docs.aws.amazon.com/Route53/latest/APIReference/API_domains_GetDomainPrices.html
    """
    # Route 53 Domains is served only from us-east-1.
    r53d = ctx.client("route53domains", region="us-east-1")
    label = ctx.unique_name("sim2real-behav-r53d-quote-").lower()

    control = r53d.get_domain_prices(DomainName=f"{label}.com")["DomainPrice"]
    assert control["Name"] == f"{label}.com", f"the control quote was named {control['Name']!r}"

    shouted = r53d.get_domain_prices(DomainName=f"{label}.COM".upper())["DomainPrice"]
    assert shouted == control, (
        f"an upper-case name was quoted {shouted!r}, the lower-case one {control!r}"
    )

    got = _refusal(lambda: r53d.get_domain_prices(DomainName="com"))
    assert got == (
        "InvalidInput",
        "Invalid request. Problems: Give domain name must contain more than 1 label",
    ), f"a bare TLD was answered {got!r}"

    got = _refusal(lambda: r53d.get_domain_prices(DomainName=f"{label}.{_UNSUPPORTED}"))
    assert got == ("UnsupportedTLD", f"The {_UNSUPPORTED} TLD is not supported"), (
        f"a name under an unsupported TLD was answered {got!r}"
    )

    tld_entry = r53d.list_prices(Tld="com")["Prices"]
    assert [p["Name"] for p in tld_entry] == ["com"], f"ListPrices(Tld='com') gave {tld_entry!r}"
    assert control["RegistrationPrice"]["Price"] == tld_entry[0]["RegistrationPrice"]["Price"], (
        f"after the refusals, {label}.com is quoted {control['RegistrationPrice']!r} "
        f"against the .com rate {tld_entry[0]['RegistrationPrice']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
