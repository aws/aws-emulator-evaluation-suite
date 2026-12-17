"""create-repository-in-deleted-customer-key-domain-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-repository-in-deleted-customer-key-domain-rejected"
GROUP = "repository-domain"
SERVICES = ["codeartifact", "kms"]

_KEY_ID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises; only ``not_found`` means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused(call) -> tuple:
    """The ``(code, message)`` that ``call`` fails with; a success is itself a failure."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _wait_for(read, done, what: str, budget_s: float = 90.0, interval_s: float = 2.0):
    """Read until ``done(value)`` holds and return that value; raise naming ``what`` on timeout."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not hold within {budget_s}s; last read {value!r}")
        time.sleep(interval_s)


def _holds(read, ok, what: str, window_s: float) -> None:
    """Read every 2 s for ``window_s`` and raise naming ``what`` on the first read ``ok`` rejects."""
    hold_until = time.monotonic() + window_s
    while True:
        value = read()
        assert ok(value), f"{what} broke within {window_s:.0f}s; read {value!r}"
        if time.monotonic() >= hold_until:
            return
        time.sleep(2)


def _domain_absent(ca, domain: str) -> bool:
    try:
        ca.describe_domain(domain=domain)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return True
        raise
    return False


def _remove_domain(ca, domain: str) -> None:
    """Delete ``domain`` and wait until it no longer describes, so the key outlives it."""
    _teardown(lambda: ca.delete_domain(domain=domain), "ResourceNotFoundException")()
    _wait_for(lambda: _domain_absent(ca, domain), bool, f"domain {domain!r} to stop describing")


def _service_grants(kms, key_id: str, principal: str) -> list:
    """The key's grants whose grantee is ``principal``, over every page."""
    return [
        g
        for page in kms.get_paginator("list_grants").paginate(KeyId=key_id)
        for g in page["Grants"]
        if g["GranteePrincipal"] == principal
    ]


def _repositories_named(ca, name: str) -> list:
    """Every listed repository whose name is ``name``, across domains and pages."""
    return [
        r
        for page in ca.get_paginator("list_repositories").paginate(repositoryPrefix=name)
        for r in page["repositories"]
        if r["name"] == name
    ]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A repository exists only inside a domain: once a customer-key domain is deleted and its
    KMS grant retired, CreateRepository naming it fails with ResourceNotFoundException, creates
    no repository and no grant, and the same call succeeds once the domain exists again.

    Reference: https://docs.aws.amazon.com/codeartifact/latest/ug/domain-overview.html
    """
    kms = ctx.client("kms")
    ca = ctx.client("codeartifact")
    domain = ctx.unique_name("sim2real-xsvc-gone-").lower()
    first_repo = ctx.unique_name("sim2real-xsvc-before-")
    late_repo = ctx.unique_name("sim2real-xsvc-after-")
    service = f"codeartifact.{ctx.region}.amazonaws.com"

    made = kms.create_key(
        Description="sim2real-xsvc key for a domain that is deleted",
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]
    key_id, key_arn = made["KeyId"], made["Arn"]
    assert re.fullmatch(_KEY_ID, key_id), f"CreateKey returned KeyId {key_id!r}, not a key UUID"
    assert key_arn == f"arn:{key_arn.split(':')[1]}:kms:{ctx.region}:{ctx.account}:key/{key_id}", (
        f"CreateKey returned an ARN of unexpected shape: {key_arn!r}"
    )
    ctx.on_cleanup(_teardown(
        lambda: kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7), "NotFoundException"))

    created = ca.create_domain(
        domain=domain, encryptionKey=key_arn, tags=[{"key": "sim2real", "value": CHECK}]
    )["domain"]
    ctx.on_cleanup(lambda: _remove_domain(ca, domain))
    assert created["encryptionKey"] == key_arn, (
        f"CreateDomain reported encryptionKey {created['encryptionKey']!r}, expected {key_arn!r}"
    )

    repo_made_at = time.monotonic()
    repo = ca.create_repository(
        domain=domain, repository=first_repo, tags=[{"key": "sim2real", "value": CHECK}]
    )["repository"]
    ctx.on_cleanup(_teardown(
        lambda: ca.delete_repository(domain=domain, repository=first_repo),
        "ResourceNotFoundException",
    ))
    expected_arn = (
        f"arn:{key_arn.split(':')[1]}:codeartifact:{ctx.region}:{ctx.account}"
        f":repository/{domain}/{first_repo}"
    )
    assert (repo["arn"], repo["domainName"]) == (expected_arn, domain), (
        f"the repository in the live domain has arn {repo['arn']!r}, domainName {repo['domainName']!r}"
    )
    _wait_for(lambda: _service_grants(kms, key_id, service), lambda g: len(g) == 1,
              "one CodeArtifact grant on the domain key")
    grant_lag_s = time.monotonic() - repo_made_at

    ca.delete_repository(domain=domain, repository=first_repo)
    ca.delete_domain(domain=domain)
    _wait_for(lambda: _domain_absent(ca, domain), bool, f"domain {domain!r} to stop describing")
    _wait_for(lambda: _service_grants(kms, key_id, service), lambda g: g == [],
              "the deleted domain's grant to be retired", budget_s=180.0)

    ctx.on_cleanup(_teardown(
        lambda: ca.delete_repository(domain=domain, repository=late_repo),
        "ResourceNotFoundException",
    ))
    expected = (
        "ResourceNotFoundException",
        f"Domain not found. Domain '{domain}' owned by account '{ctx.account}' does not exist.",
    )
    # Shortly after the delete the refusal may still describe the deleted domain by its internal
    # id; every attempt is refused, and the name-based answer follows once the delete propagates.
    got = _wait_for(
        lambda: _refused(lambda: ca.create_repository(
            domain=domain, repository=late_repo, tags=[{"key": "sim2real", "value": CHECK}])),
        lambda answer: answer == expected or answer[0] != "ResourceNotFoundException",
        "the name-based refusal of CreateRepository naming the deleted domain",
        interval_s=5.0,
    )
    assert got == expected, f"CreateRepository naming the deleted domain answered {got!r}"

    # A grant took this run's measured lag to appear on the live domain; hold both absences for
    # three times that lag (at least 10 s) so a late repository record or grant fails.
    window_s = max(3 * grant_lag_s, 10.0)
    _holds(lambda: _repositories_named(ca, late_repo), lambda r: r == [],
           "no repository record from the refused CreateRepository", window_s)
    _holds(lambda: _service_grants(kms, key_id, service), lambda g: g == [],
           "no grant on the key from the refused CreateRepository", window_s)

    again = ca.create_domain(
        domain=domain, encryptionKey=key_arn, tags=[{"key": "sim2real", "value": CHECK}]
    )["domain"]
    assert (again["status"], again["encryptionKey"]) == ("Active", key_arn), (
        f"re-creating the domain returned status {again['status']!r}, key {again['encryptionKey']!r}"
    )
    late = ca.create_repository(
        domain=domain, repository=late_repo, tags=[{"key": "sim2real", "value": CHECK}]
    )["repository"]
    assert late["domainName"] == domain, f"the repository landed in domain {late['domainName']!r}"
    listed = _repositories_named(ca, late_repo)
    assert [r["domainName"] for r in listed] == [domain], (
        f"ListRepositories shows {late_repo!r} in domains {[r['domainName'] for r in listed]!r}"
    )
    _wait_for(lambda: _service_grants(kms, key_id, service), lambda g: len(g) == 1,
              "one CodeArtifact grant on the key for the re-created domain")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
