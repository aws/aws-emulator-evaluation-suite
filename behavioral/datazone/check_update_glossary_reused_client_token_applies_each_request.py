"""update-glossary-reused-client-token-applies-each-request."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-glossary-reused-client-token-applies-each-request"
GROUP = "idempotency"
SERVICES = ["datazone"]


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
    role_name = ctx.unique_name("sim2real-dzgl-exec-")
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
                name=ctx.unique_name("sim2real-dzgl-"),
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


def _description_becomes(dz, domain_id, glossary_id, want, budget_s=60.0):
    """Poll GetGlossary until its description reads ``want``; raise naming the last value."""
    deadline = time.monotonic() + budget_s
    while True:
        got = dz.get_glossary(domainIdentifier=domain_id, identifier=glossary_id)
        if got.get("description") == want:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(
                f"GetGlossary description stayed {got.get('description')!r}, expected {want!r}"
            )
        time.sleep(1)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """UpdateGlossary does not replay a stored answer for a reused client token: the same token
    sent again re-applies its request over a later change, and with a changed body applies it."""
    dz = ctx.client("datazone")
    iam = ctx.client("iam")
    domain_id = _new_domain(ctx, dz, iam)["id"]

    project_id = dz.create_project(
        domainIdentifier=domain_id, name=ctx.unique_name("sim2real-dzgl-proj-")
    )["id"]
    ctx.on_cleanup(_teardown(
        lambda: dz.delete_project(domainIdentifier=domain_id, identifier=project_id),
        "ResourceNotFoundException",
    ))
    assert re.fullmatch(r"[a-zA-Z0-9_-]{1,36}", project_id), f"project id shape: {project_id!r}"

    name = ctx.unique_name("sim2real-dzgl-glossary-")
    glossary_id = dz.create_glossary(
        domainIdentifier=domain_id, name=name, owningProjectIdentifier=project_id,
        description="original wording",
    )["id"]

    def _disable_and_delete():
        dz.update_glossary(domainIdentifier=domain_id, identifier=glossary_id, status="DISABLED")
        dz.delete_glossary(domainIdentifier=domain_id, identifier=glossary_id)

    ctx.on_cleanup(_teardown(_disable_and_delete, "ResourceNotFoundException"))
    assert re.fullmatch(r"[a-zA-Z0-9_-]{1,36}", glossary_id), f"glossary id shape: {glossary_id!r}"

    token = ctx.unique_name("gloss-token-")
    first = dz.update_glossary(
        domainIdentifier=domain_id, identifier=glossary_id, description="first edit",
        clientToken=token,
    )
    assert (first["id"], first["name"], first["description"]) == (glossary_id, name, "first edit"), (
        f"first update answered {first['id']!r}/{first['name']!r}/{first['description']!r}"
    )
    _description_becomes(dz, domain_id, glossary_id, "first edit")

    dz.update_glossary(
        domainIdentifier=domain_id, identifier=glossary_id, description="intervening edit",
        clientToken=ctx.unique_name("gloss-other-"),
    )
    _description_becomes(dz, domain_id, glossary_id, "intervening edit")

    replay = dz.update_glossary(
        domainIdentifier=domain_id, identifier=glossary_id, description="first edit",
        clientToken=token,
    )
    assert replay["description"] == "first edit", (
        f"identical request under the first token answered {replay['description']!r}"
    )
    # the replay is applied again, so it overwrites the intervening edit
    _description_becomes(dz, domain_id, glossary_id, "first edit")

    changed = dz.update_glossary(
        domainIdentifier=domain_id, identifier=glossary_id, description="changed body",
        clientToken=token,
    )
    assert changed["description"] == "changed body", (
        f"changed request under the first token answered {changed['description']!r}"
    )
    final = _description_becomes(dz, domain_id, glossary_id, "changed body")
    assert (final["name"], final["status"]) == (name, "ENABLED"), (
        f"glossary name/status drifted to {final['name']!r}/{final['status']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
