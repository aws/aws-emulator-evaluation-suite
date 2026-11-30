"""search-unissued-next-token-rejected."""
from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "search-unissued-next-token-rejected"
GROUP = "search"
SERVICES = ["datazone"]


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """Search refuses a nextToken it never issued with ValidationException, while the token it did
    issue for the same request still returns the next page.

    Reference: https://docs.aws.amazon.com/datazone/latest/APIReference/API_Search.html
    """
    iam = ctx.client("iam")
    dz = ctx.client("datazone")
    domain_id = _own_domain(ctx, iam, dz)
    project_id = _own_project(ctx, dz, domain_id)

    stem = "sim2real" + uuid.uuid4().hex[:8]
    ids = {}
    for suffix in ("papa", "lima"):
        ids[stem + suffix] = _own_glossary(ctx, dz, domain_id, project_id, stem + suffix)
    _await_search(dz, domain_id, project_id, set(ids.values()), "ASCENDING")

    request = {
        "domainIdentifier": domain_id,
        "searchScope": "GLOSSARY",
        "owningProjectIdentifier": project_id,
        "sort": {"attribute": "name", "order": "ASCENDING"},
        "maxResults": 1,
    }
    head = dz.search(**request)
    issued = head.get("nextToken")
    assert issued, f"expected a nextToken after the first of two matches, got page {head['items']!r}"
    assert [i["glossaryItem"]["name"] for i in head["items"]] == [stem + "lima"], (
        f"expected the first page to hold {stem + 'lima'!r}, got {head['items']!r}"
    )

    forged = "sim2real" + uuid.uuid4().hex
    got = _refusal(lambda: dz.search(**request, nextToken=forged))
    assert got == ("ValidationException", "The token is malformed"), (
        f"expected ValidationException 'The token is malformed' for an unissued token, got {got!r}"
    )

    tail = dz.search(**request, nextToken=issued)
    names = [i["glossaryItem"]["name"] for i in tail["items"]]
    assert names == [stem + "papa"], f"the issued token should return {stem + 'papa'!r}, got {names!r}"
    assert "nextToken" not in tail, f"the second of two matches is the last page, got token {tail.get('nextToken')!r}"


def _refusal(call):
    """(code, message) of a refused call; an accepted call is itself a failure."""
    try:
        resp = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was accepted, returning {len(resp.get('items', []))} item(s)")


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
