"""import-firewall-domains-non-replace-operation-rejected-keeps-existing-domains."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "import-firewall-domains-non-replace-operation-rejected-keeps-existing-domains"
GROUP = "dns-firewall-domain-list"
SERVICES = ["route53resolver"]

_SEEDED = ["retained.example.com", "superseded.example.net"]
_FILE_LINES = ["retained.example.com", "arriving-one.example.org", "*.arriving-two.example.net"]
_KEY = "imports/domains.txt"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, it answered {answer!r}")


def _settled_list(r53r, list_id: str, budget_s: float) -> dict:
    """Read the domain list until it leaves IMPORTING/UPDATING; raise on any other end state."""
    deadline = time.monotonic() + budget_s
    pause = 1.0
    while True:
        dl = r53r.get_firewall_domain_list(FirewallDomainListId=list_id)["FirewallDomainList"]
        if dl["Status"] == "COMPLETE":
            return dl
        if dl["Status"] not in ("IMPORTING", "UPDATING"):
            raise AssertionError(f"domain list ended in {dl['Status']!r}: {dl.get('StatusMessage')!r}")
        if time.monotonic() > deadline:
            raise AssertionError(f"domain list still {dl['Status']!r} after {budget_s:.0f}s")
        time.sleep(pause)
        pause = min(pause * 1.5, 2.0)


def _domains(r53r, list_id: str) -> list:
    out = []
    token = None
    while True:
        kwargs = {"FirewallDomainListId": list_id}
        if token:
            kwargs["NextToken"] = token
        page = r53r.list_firewall_domains(**kwargs)
        out.extend(page["Domains"])
        token = page.get("NextToken")
        if not token:
            return out


def _fqdn(names) -> list:
    return sorted(n if n.endswith(".") else n + "." for n in names)


def _empty_bucket_then_delete(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        for obj in page.get("Versions", []) + page.get("DeleteMarkers", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"], VersionId=obj["VersionId"])
    s3.delete_bucket(Bucket=bucket)


def _delete_list_and_wait(r53r, list_id: str, budget_s: float) -> None:
    r53r.delete_firewall_domain_list(FirewallDomainListId=list_id)
    deadline = time.monotonic() + budget_s
    while True:
        try:
            r53r.get_firewall_domain_list(FirewallDomainListId=list_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"domain list still readable {budget_s:.0f}s after its delete")
        time.sleep(2.0)


@tags(
    "axis:rejection",
    "cap:c2",
    "cap:c4",
    "concern:negative-classes",
    "concern:representation",
    "plane:control",
)
def run(ctx) -> None:
    """ImportFirewallDomains refuses an Operation other than REPLACE and leaves a populated list as
    it was; REPLACE then makes the list exactly the file's domains, dropping the ones not in it.

    Reference: https://docs.aws.amazon.com/Route53/latest/APIReference/API_route53resolver_ImportFirewallDomains.html
    """
    r53r = ctx.client("route53resolver")
    s3 = ctx.client("s3")
    left = ctx.time_left()
    left = 600.0 if left is None else left
    wait_s = max(30.0, min(240.0, left / 3))

    bucket = ctx.unique_name("sim2real-r53r-fdrep").lower()
    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda b=bucket: _empty_bucket_then_delete(s3, b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_object(Bucket=bucket, Key=_KEY, Body=("\n".join(_FILE_LINES) + "\n").encode("ascii"))
    file_url = f"s3://{bucket}/{_KEY}"

    list_name = ctx.unique_name("sim2real-r53r-fdrep-list")
    created = r53r.create_firewall_domain_list(
        CreatorRequestId=str(uuid.uuid4()),
        Name=list_name,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["FirewallDomainList"]
    list_id = created["Id"]
    ctx.on_cleanup(
        _teardown(lambda i=list_id: _delete_list_and_wait(r53r, i, wait_s), "ResourceNotFoundException")
    )
    assert re.fullmatch(r"rslvr-fdl-[0-9a-f]+", list_id), f"domain list id form: {list_id!r}"

    r53r.update_firewall_domains(FirewallDomainListId=list_id, Operation="ADD", Domains=_SEEDED)
    seeded = _settled_list(r53r, list_id, wait_s)
    assert seeded["DomainCount"] == len(_SEEDED), f"seeded DomainCount {seeded['DomainCount']!r}"
    assert sorted(_domains(r53r, list_id)) == _fqdn(_SEEDED), "the seeded domains did not list back"

    code, message = _refusal(
        lambda: r53r.import_firewall_domains(
            FirewallDomainListId=list_id, Operation="ADD", DomainFileUrl=file_url
        )
    )
    assert (code, message) == (
        "ValidationException",
        "1 validation error detected: Value 'ADD' at 'operation' failed to satisfy constraint: "
        "Member must satisfy enum value set: [REPLACE]",
    ), f"an import with Operation ADD answered {(code, message)!r}"

    after_refusal = r53r.get_firewall_domain_list(FirewallDomainListId=list_id)["FirewallDomainList"]
    assert (after_refusal["Status"], after_refusal["DomainCount"]) == ("COMPLETE", len(_SEEDED)), (
        f"the refused import changed the list: {after_refusal['Status']!r}, "
        f"{after_refusal['DomainCount']!r} domains"
    )
    kept = sorted(_domains(r53r, list_id))
    assert kept == _fqdn(_SEEDED), f"after the refused import the list holds {kept!r}"

    started = r53r.import_firewall_domains(
        FirewallDomainListId=list_id, Operation="REPLACE", DomainFileUrl=file_url
    )
    assert (started["Id"], started["Name"]) == (list_id, list_name), (
        f"the REPLACE import answered for {started.get('Id')!r}/{started.get('Name')!r}"
    )
    assert started["Status"] in ("IMPORTING", "COMPLETE"), f"import Status {started['Status']!r}"

    replaced = _settled_list(r53r, list_id, wait_s)
    assert replaced["DomainCount"] == len(_FILE_LINES), (
        f"after REPLACE DomainCount is {replaced['DomainCount']!r}, expected {len(_FILE_LINES)}"
    )
    final = sorted(_domains(r53r, list_id))
    assert final == _fqdn(_FILE_LINES), (
        f"after REPLACE the list holds {final!r}, expected exactly {_fqdn(_FILE_LINES)!r}"
    )
    assert "superseded.example.net." not in final, f"a domain missing from the file survived: {final!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
