"""domain-units-for-parent-list-direct-children-once-each."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "domain-units-for-parent-list-direct-children-once-each"
GROUP = "pagination"
SERVICES = ["datazone"]

_CHILDREN = 4
_PAGE = 1


def _teardown(undo, *not_found):
    """Run ``undo``; only the resource's own not-found codes count as already gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _live_domain_ids(dz):
    return {
        d["id"]
        for page in dz.get_paginator("list_domains").paginate()
        for d in page["items"]
        if d["status"] != "DELETED"
    }


def _after_domains(dz, owned, undo, budget_s=120.0):
    """Run ``undo`` only once no domain in ``owned`` is listed, so nothing still using it remains."""
    deadline = time.monotonic() + budget_s
    while set(owned) & _live_domain_ids(dz):
        if time.monotonic() > deadline:
            raise AssertionError("a domain using this role is still listed; the role is kept")
        time.sleep(2)
    undo()


def _delete_domain_and_wait(dz, domain_id, budget_s=300.0):
    """Cascade-delete the domain, then poll the domain list until it no longer names it."""
    try:
        dz.delete_domain(identifier=domain_id, cascadeDelete=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + budget_s
    while domain_id in _live_domain_ids(dz):
        if time.monotonic() > deadline:
            raise AssertionError(f"domain still listed {budget_s:.0f}s after its delete")
        time.sleep(2)


def _new_domain(ctx, dz, iam):
    """A V1 domain of the check's own, with its own execution role, polled to AVAILABLE."""
    role_name = ctx.unique_name("sim2real-dzdc-exec-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "datazone.amazonaws.com"},
            "Action": ["sts:AssumeRole", "sts:TagSession", "sts:SetContext"],
        }],
    }
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    owned = []
    ctx.on_cleanup(_teardown(
        lambda: _after_domains(dz, owned, lambda: iam.delete_role(RoleName=role_name)),
        "NoSuchEntity",
    ))

    created = None
    for attempt in range(10):
        try:
            created = dz.create_domain(
                name=ctx.unique_name("sim2real-dzdc-"),
                domainExecutionRole=role_arn,
                tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            # a new role is refused until IAM has propagated it
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    domain_id = created["id"]
    owned.append(domain_id)
    ctx.on_cleanup(lambda: _delete_domain_and_wait(dz, domain_id))
    assert re.fullmatch(r"dzd[-_][a-zA-Z0-9_-]{1,36}", domain_id), f"domain id shape: {domain_id!r}"

    deadline = time.monotonic() + 300
    while True:
        domain = dz.get_domain(identifier=domain_id)
        if domain["status"] == "AVAILABLE":
            return domain
        assert domain["status"] == "CREATING", f"domain left CREATING as {domain['status']!r}"
        if time.monotonic() > deadline:
            raise AssertionError("domain did not reach AVAILABLE within 300s")
        time.sleep(2)


def _listing(dz, domain_id, parent_id):
    """Every unit ListDomainUnitsForParent returns for ``parent_id``, following any nextToken."""
    items, token = [], None
    for _ in range(50):
        kwargs = {"domainIdentifier": domain_id, "parentDomainUnitIdentifier": parent_id,
                  "maxResults": _PAGE}
        if token:
            kwargs["nextToken"] = token
        resp = dz.list_domain_units_for_parent(**kwargs)
        items.extend(resp["items"])
        token = resp.get("nextToken")
        if not token:
            return items
    raise AssertionError("listing did not end within 50 responses")


def _unit(ctx, dz, domain_id, parent_id):
    name = ctx.unique_name("sim2real-dzdc-unit-")
    unit_id = dz.create_domain_unit(
        domainIdentifier=domain_id, name=name, parentDomainUnitIdentifier=parent_id
    )["id"]
    ctx.on_cleanup(_teardown(
        lambda: dz.delete_domain_unit(domainIdentifier=domain_id, identifier=unit_id),
        "ResourceNotFoundException",
    ))
    assert re.fullmatch(r"[a-z0-9_\-]+", unit_id), f"domain unit id shape: {unit_id!r}"
    return unit_id, name


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Listing a parent's domain units returns each of its direct children exactly once under
    its own name, across every response, and leaves out a unit nested one level further down."""
    dz = ctx.client("datazone")
    iam = ctx.client("iam")
    domain = _new_domain(ctx, dz, iam)
    domain_id = domain["id"]
    root_id = domain["rootDomainUnitId"]
    assert re.fullmatch(r"[a-z0-9_\-]{1,256}", root_id), f"root domain unit id shape: {root_id!r}"

    children = dict(_unit(ctx, dz, domain_id, root_id) for _ in range(_CHILDREN))
    nested_parent = sorted(children)[0]
    grandchild_id, grandchild_name = _unit(ctx, dz, domain_id, nested_parent)

    deadline = time.monotonic() + 120
    while True:
        listed = _listing(dz, domain_id, root_id)
        if set(children) <= {i["id"] for i in listed}:
            break
        if time.monotonic() > deadline:
            missing = len(set(children) - {i["id"] for i in listed})
            raise AssertionError(f"{missing} created child unit(s) still absent from the listing")
        time.sleep(2)

    ids = [i["id"] for i in listed]
    assert len(ids) == len(set(ids)), f"{len(ids) - len(set(ids))} unit(s) listed more than once"
    assert grandchild_id not in ids, "a unit nested under a child is listed under the root"
    assert set(ids) == set(children), (
        f"root listing holds {len(set(ids) - set(children))} unit(s) beyond its "
        f"{len(children)} direct children"
    )
    names = {i["id"]: i["name"] for i in listed}
    misnamed = sum(1 for u, n in children.items() if names[u] != n)
    assert not misnamed, f"{misnamed} child unit(s) listed under another name"

    nested = _listing(dz, domain_id, nested_parent)
    assert [(i["id"], i["name"]) for i in nested] == [(grandchild_id, grandchild_name)], (
        f"the child's listing holds {len(nested)} unit(s), expected only its one nested unit"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
