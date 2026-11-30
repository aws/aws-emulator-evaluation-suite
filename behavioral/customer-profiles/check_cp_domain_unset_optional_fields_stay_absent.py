"""cp-domain-unset-optional-fields-stay-absent."""

from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cp-domain-unset-optional-fields-stay-absent"
GROUP = "domain-config"
SERVICES = ["customer-profiles"]


def _make_domain(ctx, **kw) -> str:
    """A fresh domain under ctx.unique_name, with its delete registered immediately."""
    cp = ctx.client("customer-profiles")
    name = ctx.unique_name("sim2real-behav-cp-")
    kw.setdefault("DefaultExpirationDays", 366)
    cp.create_domain(DomainName=name, **kw)
    ctx.on_cleanup(lambda: cp.delete_domain(DomainName=name))
    return name


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Optional domain properties left unset are ABSENT from GetDomain, while Tags is
    present-but-empty and the declared expiration day count still reads back correctly.
    """
    cp = ctx.client("customer-profiles")
    domain = _make_domain(ctx)
    got = cp.get_domain(DomainName=domain)

    for field in ("DefaultEncryptionKey", "DeadLetterQueueUrl", "Matching", "RuleBasedMatching"):
        assert field not in got, (
            f"GetDomain reports {field}={got[field]!r} on a domain created without it; real AWS "
            f"omits the key entirely"
        )
    assert got["Tags"] == {}, (
        f"Tags on an untagged domain is {got.get('Tags')!r}; real AWS returns it PRESENT and "
        f"empty, not absent and not null"
    )
    assert got["DefaultExpirationDays"] == 366, (
        f"the response is not merely sparse: DefaultExpirationDays reads "
        f"{got.get('DefaultExpirationDays')!r}, expected 366"
    )

    arn = f"arn:aws:profile:{ctx.region}:{ctx.account}:domains/{domain}"
    cp.tag_resource(resourceArn=arn, tags={"sim2real": CHECK})


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
