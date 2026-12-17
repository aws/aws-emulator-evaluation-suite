"""import-firewall-domains-wildcard-file-replaces-list."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "import-firewall-domains-wildcard-file-replaces-list"
GROUP = "domain-import"
SERVICES = ["route53resolver"]


def _gone_ok(undo, *missing: str):
    """Cleanup that runs ``undo`` and treats only the named not-found codes as already done."""

    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in missing:
                return
            raise

    return go


def _settled(r53r, list_id: str, budget_s: float) -> dict:
    """The domain list once it leaves IMPORTING/UPDATING, read by id."""
    deadline = time.monotonic() + budget_s
    while True:
        found = r53r.get_firewall_domain_list(FirewallDomainListId=list_id)["FirewallDomainList"]
        if found["Status"] not in ("IMPORTING", "UPDATING"):
            return found
        if time.monotonic() > deadline:
            raise AssertionError(f"domain list still {found['Status']!r} after {budget_s}s")
        time.sleep(2)


def _stored(r53r, list_id: str) -> set[str]:
    names: set[str] = set()
    for page in r53r.get_paginator("list_firewall_domains").paginate(FirewallDomainListId=list_id):
        names.update(page["Domains"])
    return names


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A REPLACE import from an S3 file keeps a leading-asterisk entry as a wildcard, and a
    second import leaves the list holding exactly the second file's domains.

    Reference: https://docs.aws.amazon.com/Route53/latest/APIReference/API_route53resolver_ImportFirewallDomains.html
    """
    s3 = ctx.client("s3")
    r53r = ctx.client("route53resolver")
    token = ctx.unique_name("w").lower().replace("_", "-")[-12:].strip("-")

    bucket = ctx.unique_name("sim2real-fwimport-").lower().replace("_", "-")[:63]
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_gone_ok(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    first = [f"*.wild-{token}.example.com", f"exact-{token}.example.org"]
    second = [f"*.next-{token}.example.net"]
    for key, lines in (("first.txt", first), ("second.txt", second)):
        s3.put_object(Bucket=bucket, Key=key, Body=("\n".join(lines) + "\n").encode())
        ctx.on_cleanup(
            _gone_ok(lambda k=key: s3.delete_object(Bucket=bucket, Key=k), "NoSuchBucket")
        )

    list_id = r53r.create_firewall_domain_list(
        CreatorRequestId=ctx.unique_name("sim2real-fwimport-req-"),
        Name=ctx.unique_name("sim2real-fwimport-")[:64],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["FirewallDomainList"]["Id"]
    ctx.on_cleanup(
        _gone_ok(
            lambda: r53r.delete_firewall_domain_list(FirewallDomainListId=list_id),
            "ResourceNotFoundException",
        )
    )

    started = r53r.import_firewall_domains(
        FirewallDomainListId=list_id, Operation="REPLACE", DomainFileUrl=f"s3://{bucket}/first.txt"
    )
    assert started["Id"] == list_id, f"import answered for list {started['Id']!r}"
    after_first = _settled(r53r, list_id, 120.0)
    assert after_first["Status"] == "COMPLETE", (
        f"first import ended {after_first['Status']!r}: {after_first.get('StatusMessage')!r}"
    )
    want_first = {d + "." for d in first}
    got_first = _stored(r53r, list_id)
    assert got_first == want_first, f"after the first import the list holds {sorted(got_first)!r}"
    wildcard = next(d for d in got_first if d.startswith("*"))
    assert wildcard == f"*.wild-{token}.example.com.", f"wildcard entry stored as {wildcard!r}"
    assert after_first["DomainCount"] == len(first), (
        f"DomainCount after the first import is {after_first['DomainCount']!r}"
    )

    r53r.import_firewall_domains(
        FirewallDomainListId=list_id, Operation="REPLACE", DomainFileUrl=f"s3://{bucket}/second.txt"
    )
    after_second = _settled(r53r, list_id, 120.0)
    assert after_second["Status"] == "COMPLETE", (
        f"second import ended {after_second['Status']!r}: {after_second.get('StatusMessage')!r}"
    )
    got_second = _stored(r53r, list_id)
    assert got_second == {d + "." for d in second}, (
        f"after the second import the list holds {sorted(got_second)!r}; the first file's "
        f"domains should be gone"
    )
    assert after_second["DomainCount"] == len(second), (
        f"DomainCount after the second import is {after_second['DomainCount']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
