"""list-domains-item-agrees-with-describe-domain."""
from __future__ import annotations

import time
from datetime import datetime

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-domains-item-agrees-with-describe-domain"
GROUP = "domain-listing"
SERVICES = ["codeartifact"]

_TAG = [{"key": "sim2real", "value": CHECK}]
_SHARED = ("arn", "createdTime", "encryptionKey", "name", "owner", "status")


def _delete_domain(ca, domain: str) -> None:
    """Delete the domain; not-found means it is already gone, anything else raises."""
    try:
        ca.delete_domain(domain=domain)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _listed(ca, domain: str, present: bool):
    """The ListDomains entry for ``domain`` once its presence matches ``present``, over all pages."""
    deadline = time.monotonic() + 60
    while True:
        entries = [
            d
            for page in ca.get_paginator("list_domains").paginate()
            for d in page["domains"]
            if d["name"] == domain
        ]
        if bool(entries) == present:
            return entries
        if time.monotonic() > deadline:
            state = "listed" if present else "absent"
            raise AssertionError(f"domain {domain!r} was never {state} in ListDomains")
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A domain's ListDomains summary carries the same arn, creation time, key, name, owner and
    status as DescribeDomain, and the domain leaves the listing once deleted.
    """
    ca = ctx.client("codeartifact")
    domain = ctx.unique_name("sim2real-ca-ld-").lower()
    ca.create_domain(domain=domain, tags=_TAG)
    ctx.on_cleanup(lambda: _delete_domain(ca, domain))

    described = ca.describe_domain(domain=domain)["domain"]
    assert described["owner"] == ctx.account, (
        f"DescribeDomain owner was {described['owner']!r}, expected the caller's account"
    )
    assert described["status"] == "Active", f"a new domain's status was {described['status']!r}"
    expected_arn = f"arn:aws:codeartifact:{ctx.region}:{ctx.account}:domain/{domain}"
    assert described["arn"] == expected_arn, (
        f"DescribeDomain arn was {described['arn']!r}, expected {expected_arn!r}"
    )
    assert isinstance(described.get("createdTime"), datetime), (
        f"DescribeDomain createdTime was {described.get('createdTime')!r}, expected a timestamp"
    )
    key = described["encryptionKey"]
    assert key.startswith(f"arn:aws:kms:{ctx.region}:{ctx.account}:key/"), (
        f"the domain's encryption key is not a KMS key arn in this account and Region: {key!r}"
    )

    entries = _listed(ca, domain, present=True)
    assert len(entries) == 1, f"ListDomains returned {len(entries)} entries named {domain!r}"
    summary = entries[0]
    missing = [field for field in _SHARED if field not in summary]
    assert not missing, f"the ListDomains summary omits {missing!r}"
    differ = {
        field: (summary[field], described[field])
        for field in _SHARED
        if summary[field] != described[field]
    }
    assert not differ, f"ListDomains and DescribeDomain disagree (listed, described): {differ!r}"

    ca.delete_domain(domain=domain)
    _listed(ca, domain, present=False)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
