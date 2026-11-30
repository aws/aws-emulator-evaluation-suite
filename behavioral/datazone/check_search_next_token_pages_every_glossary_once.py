"""search-next-token-pages-every-glossary-once."""
from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "search-next-token-pages-every-glossary-once"
GROUP = "search"
SERVICES = ["datazone"]


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """Search with a small maxResults hands a nextToken on each full page until the last, which has
    none, and the pages together list every match exactly once in the one-page order.

    Reference: https://docs.aws.amazon.com/datazone/latest/APIReference/API_Search.html
    """
    iam = ctx.client("iam")
    dz = ctx.client("datazone")
    domain_id = _own_domain(ctx, iam, dz)
    project_id = _own_project(ctx, dz, domain_id)

    stem = "sim2real" + uuid.uuid4().hex[:8]
    ids = {}
    for suffix in ("kilo", "bravo", "oscar", "hotel", "mike"):
        ids[stem + suffix] = _own_glossary(ctx, dz, domain_id, project_id, stem + suffix)
    whole = _await_search(dz, domain_id, project_id, set(ids.values()), "ASCENDING")
    assert len(whole) == 5, f"expected 5 glossaries on one page, got {len(whole)}: {whole!r}"

    pages, token = [], None
    for _ in range(6):
        kwargs = {"nextToken": token} if token else {}
        page = dz.search(
            domainIdentifier=domain_id,
            searchScope="GLOSSARY",
            owningProjectIdentifier=project_id,
            sort={"attribute": "name", "order": "ASCENDING"},
            maxResults=2,
            **kwargs,
        )
        pages.append(page)
        token = page.get("nextToken")
        if not token:
            break
    sizes = [len(p["items"]) for p in pages]
    assert sizes == [2, 2, 1], f"expected pages of 2, 2 and 1 items, got {sizes!r}"
    assert all(p.get("nextToken") for p in pages[:-1]), "a page before the last carried no nextToken"
    assert "nextToken" not in pages[-1], f"the last page still carried a nextToken: {pages[-1].get('nextToken')!r}"
    totals = [p.get("totalMatchCount") for p in pages]
    assert totals == [5, 5, 5], f"expected totalMatchCount 5 on every page, got {totals!r}"

    paged = [(i["glossaryItem"]["name"], i["glossaryItem"]["id"]) for p in pages for i in p["items"]]
    paged_ids = [gid for _, gid in paged]
    assert len(set(paged_ids)) == len(paged_ids), f"a glossary appeared on two pages: {paged!r}"
    assert paged == whole, f"the pages joined {paged!r} differ from the single page {whole!r}"
    assert [n for n, _ in paged] == sorted(ids), f"expected names {sorted(ids)!r}, got {[n for n, _ in paged]!r}"


# ===== helpers =====
def _teardown(undo, *not_found):
    """A cleanup that runs ``undo()``; only the named not-found codes mean it is already gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _remove_domain(dz, domain_id, budget_s=600.0):
    """Delete the domain and wait until ListDomains no longer shows it live, so its role outlives it."""
    dz.delete_domain(identifier=domain_id, skipDeletionCheck=True)
    deadline = time.monotonic() + budget_s
    while True:
        status = None
        for page in dz.get_paginator("list_domains").paginate():
            for item in page["items"]:
                if item["id"] == domain_id:
                    status = item["status"]
        if status in (None, "DELETED"):
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"domain still {status!r} after {budget_s}s of waiting for its delete")
        time.sleep(2)


def _own_domain(ctx, iam, dz):
    """A fresh domain whose execution role the check creates; returns the domain id."""
    role_name = ctx.unique_name("sim2real-dzrole-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "datazone.amazonaws.com"},
                "Action": ["sts:AssumeRole", "sts:TagSession"],
            }
        ],
    }
    role = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    domain_name = ctx.unique_name("sim2real-dzdom-")
    created = None
    for attempt in range(10):
        try:
            created = dz.create_domain(
                name=domain_name,
                description="sim2real",
                domainExecutionRole=role["Role"]["Arn"],
                tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            err = exc.response["Error"]
            # A new role takes a few seconds before DataZone can assume it.
            if err["Code"] != "AccessDeniedException" or not err["Message"].startswith("Unable to assume role"):
                raise
            if attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    domain_id = created["id"]
    ctx.on_cleanup(_teardown(lambda: _remove_domain(dz, domain_id), "ResourceNotFoundException"))
    deadline = time.monotonic() + 300
    while True:
        status = dz.get_domain(identifier=domain_id)["status"]
        if status == "AVAILABLE":
            return domain_id
        if status == "CREATION_FAILED" or time.monotonic() > deadline:
            raise AssertionError(f"domain did not become AVAILABLE; last status {status!r}")
        time.sleep(2)


def _while_role_propagates(call):
    """Run the domain's first write, retrying while DataZone cannot yet assume the new role."""
    for attempt in range(10):
        try:
            return call()
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "AccessDeniedException" or "sts:AssumeRole" not in err["Message"] or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))


def _own_project(ctx, dz, domain_id):
    """A project in the check's domain to own what it catalogs."""
    name = ctx.unique_name("sim2real-dzproj-")
    project_id = _while_role_propagates(lambda: dz.create_project(domainIdentifier=domain_id, name=name))["id"]
    ctx.on_cleanup(
        _teardown(
            lambda: dz.delete_project(domainIdentifier=domain_id, identifier=project_id, skipDeletionCheck=True),
            "ResourceNotFoundException",
        )
    )
    return project_id


def _own_glossary(ctx, dz, domain_id, project_id, name):
    """An enabled glossary; its cleanup disables it first, as DeleteGlossary requires."""
    glossary_id = dz.create_glossary(
        domainIdentifier=domain_id, owningProjectIdentifier=project_id, name=name, status="ENABLED"
    )["id"]

    def _drop():
        dz.update_glossary(domainIdentifier=domain_id, identifier=glossary_id, status="DISABLED")
        dz.delete_glossary(domainIdentifier=domain_id, identifier=glossary_id)

    ctx.on_cleanup(_teardown(_drop, "ResourceNotFoundException"))
    return glossary_id


def _search_names(dz, domain_id, project_id, order):
    """Every glossary the project owns, as (name, id) pairs in Search's name order."""
    seen, token = [], None
    for _ in range(20):
        kwargs = {"nextToken": token} if token else {}
        page = dz.search(
            domainIdentifier=domain_id,
            searchScope="GLOSSARY",
            owningProjectIdentifier=project_id,
            sort={"attribute": "name", "order": order},
            maxResults=50,
            **kwargs,
        )
        seen.extend((i["glossaryItem"]["name"], i["glossaryItem"]["id"]) for i in page["items"])
        token = page.get("nextToken")
        if not token:
            return seen
    raise AssertionError(f"Search kept returning a nextToken after 20 pages; {len(seen)} items so far")


def _await_search(dz, domain_id, project_id, want, order, budget_s=180.0):
    """Poll Search until it lists exactly the glossaries in ``want`` (the index updates after a write)."""
    deadline = time.monotonic() + budget_s
    while True:
        got = _search_names(dz, domain_id, project_id, order)
        if {gid for _, gid in got} == want:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"Search never converged on the {len(want)} own glossaries; last saw {got!r}")
        time.sleep(2)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
