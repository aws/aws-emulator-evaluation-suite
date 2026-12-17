"""glossary-term-client-token-replay-returns-the-first-term."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "glossary-term-client-token-replay-returns-the-first-term"
GROUP = "idempotency"
SERVICES = ["datazone"]

_DOMAIN_ID = re.compile(r"dzd[-_][a-zA-Z0-9_-]{1,36}")
_ENTITY_ID = re.compile(r"[a-zA-Z0-9_-]{1,36}")


@tags("axis:happy-path", "cap:c2", "concern:representation", "concern:negative-classes",
      "plane:control")
def run(ctx) -> None:
    """CreateGlossaryTerm repeated with its client token answers the first term and makes no second:
    the name under a fresh token is refused with ConflictException, and once that one term is
    deleted the glossary, refused deletion while it held a term, deletes.
    """
    dz = ctx.client("datazone")
    domain_id, project_id = _domain_with_project(ctx, dz)
    glossary_id = dz.create_glossary(
        domainIdentifier=domain_id, owningProjectIdentifier=project_id,
        name=ctx.unique_name("sim2real-tokgl-"), status="ENABLED")["id"]
    ctx.on_cleanup(_teardown(lambda: _disable_and_delete(
        dz.update_glossary, dz.delete_glossary, domain_id, glossary_id), "ResourceNotFoundException"))
    assert _ENTITY_ID.fullmatch(glossary_id), f"CreateGlossary id has an unexpected shape: {glossary_id!r}"

    name = ctx.unique_name("sim2real-tokterm-")
    request = {"domainIdentifier": domain_id, "glossaryIdentifier": glossary_id, "name": name,
               "shortDescription": "Net revenue after returns",
               "clientToken": ctx.unique_name("term-token-")}
    first = dz.create_glossary_term(**request)
    term_id = first["id"]
    ctx.on_cleanup(_teardown(lambda: _disable_and_delete(
        dz.update_glossary_term, dz.delete_glossary_term, domain_id, term_id), "ResourceNotFoundException"))
    assert _ENTITY_ID.fullmatch(term_id), f"CreateGlossaryTerm id has an unexpected shape: {term_id!r}"

    replay = dz.create_glossary_term(**request)
    if replay["id"] != term_id:
        ctx.on_cleanup(_teardown(lambda tid=replay["id"]: _disable_and_delete(
            dz.update_glossary_term, dz.delete_glossary_term, domain_id, tid), "ResourceNotFoundException"))
    assert replay["id"] == term_id, "the replayed CreateGlossaryTerm answered a different term id"
    echoed = (replay["name"], replay["glossaryId"], replay.get("shortDescription"))
    assert echoed == (name, glossary_id, request["shortDescription"]), (
        f"the replay's name, glossary and description match as "
        f"{(echoed[0] == name, echoed[1] == glossary_id, echoed[2])!r}")

    fresh = dict(request, clientToken=ctx.unique_name("term-token-other-"))
    refused = _refusal(ctx, dz, domain_id, lambda: dz.create_glossary_term(**fresh))
    want = ("ConflictException", f"Conflict with glossaryTerm {term_id}")
    assert refused == want, f"a second term of the same name answered {refused!r}, expected {want!r}"

    held = _refusal(ctx, dz, domain_id, lambda: _disable_and_delete(
        dz.update_glossary, dz.delete_glossary, domain_id, glossary_id))
    want_held = ("ConflictException", "Glossary can't be deleted while having glossary terms attached")
    assert held == want_held, f"deleting the glossary that holds the term answered {held!r}"

    _disable_and_delete(dz.update_glossary_term, dz.delete_glossary_term, domain_id, term_id)
    _until_deleted(lambda: dz.delete_glossary(domainIdentifier=domain_id, identifier=glossary_id))
    gone = _until_refused(lambda: dz.get_glossary(domainIdentifier=domain_id, identifier=glossary_id))
    want_gone = ("ResourceNotFoundException",
                 "The given Glossary doesn't exist. Try creating Glossary before accessing it.")
    assert gone == want_gone, f"GetGlossary after its delete answered {gone!r}, expected {want_gone!r}"


def _refusal(ctx, dz, domain_id, call):
    """(code, message) of the error ``call`` raises; a term it made is torn down and fails the check."""
    try:
        made = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    if made and "id" in made:
        ctx.on_cleanup(_teardown(lambda tid=made["id"]: _disable_and_delete(
            dz.update_glossary_term, dz.delete_glossary_term, domain_id, tid), "ResourceNotFoundException"))
    raise AssertionError(f"expected a refusal, but the call succeeded: {made!r}")


def _until_deleted(call, budget_s=60.0):
    """Run a delete until the term's removal is visible to it; Conflict means a term is still held."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ConflictException" or time.monotonic() > deadline:
                raise
        time.sleep(2)


def _until_refused(call, budget_s=60.0):
    """(code, message) of the first refusal ``call`` answers; a delete may take a moment to show."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            call()
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
        if time.monotonic() > deadline:
            raise AssertionError(f"the deleted resource was still readable {budget_s}s after its delete")
        time.sleep(2)


def _teardown(undo, *not_found):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise
    return run_undo


def _retry_denied(call, attempts=10):
    """Run ``call``; a just-created role DataZone assumes answers AccessDenied until IAM propagates."""
    for attempt in range(attempts):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == attempts - 1:
                raise
            time.sleep(min(2 ** attempt, 8))
    raise AssertionError("unreachable")


def _domain_with_project(ctx, dz):
    """A new domain, its execution role and one project; torn down after what they hold."""
    import json

    iam = ctx.client("iam")
    role_name = ctx.unique_name("sim2real-dpexec-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "datazone.amazonaws.com"},
        "Action": ["sts:AssumeRole", "sts:TagSession", "sts:SetContext"]}]}
    role_arn = iam.create_role(RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))

    domain_id = _retry_denied(lambda: dz.create_domain(
        name=ctx.unique_name("sim2real-dpdom-"), domainExecutionRole=role_arn,
        tags={"sim2real": CHECK}))["id"]
    ctx.on_cleanup(lambda: _delete_domain(dz, domain_id))
    assert _DOMAIN_ID.fullmatch(domain_id), f"CreateDomain id has an unexpected shape: {domain_id!r}"
    left = ctx.time_left()
    deadline = time.monotonic() + (300.0 if left is None else max(30.0, min(300.0, left - 120)))
    while True:
        status = dz.get_domain(identifier=domain_id)["status"]
        if status == "AVAILABLE":
            break
        assert status == "CREATING" and time.monotonic() < deadline, (
            f"domain is {status!r} rather than AVAILABLE")
        time.sleep(2)

    project_id = _retry_denied(lambda: dz.create_project(
        domainIdentifier=domain_id, name=ctx.unique_name("sim2real-dpproj-")))["id"]
    ctx.on_cleanup(_teardown(
        lambda: dz.delete_project(domainIdentifier=domain_id, identifier=project_id, skipDeletionCheck=True),
        "ResourceNotFoundException"))
    assert _ENTITY_ID.fullmatch(project_id), f"CreateProject id has an unexpected shape: {project_id!r}"
    return domain_id, project_id


def _delete_domain(dz, domain_id, budget_s=240.0):
    """Delete the domain and wait until the listing no longer shows it live, so its role outlives it."""
    try:
        dz.delete_domain(identifier=domain_id, skipDeletionCheck=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + budget_s
    while True:
        listed = [d["status"] for page in dz.get_paginator("list_domains").paginate()
                  for d in page["items"] if d["id"] == domain_id]
        if not listed or listed[0] == "DELETED":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"domain still {listed[0]!r} {budget_s}s after DeleteDomain")
        time.sleep(2)


def _disable_and_delete(update, delete, domain_id, identifier):
    """A glossary or term is deleted only once it is DISABLED."""
    update(domainIdentifier=domain_id, identifier=identifier, status="DISABLED")
    delete(domainIdentifier=domain_id, identifier=identifier)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
