"""data-product-get-reads-back-each-created-member."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "data-product-get-reads-back-each-created-member"
GROUP = "data-plane"
SERVICES = ["datazone"]

_DOMAIN_ID = re.compile(r"dzd[-_][a-zA-Z0-9_-]{1,36}")
_ENTITY_ID = re.compile(r"[a-zA-Z0-9_-]{1,36}")


@tags("axis:happy-path", "cap:c2", "concern:representation", "concern:data-plane", "plane:data",
      "dp:api")
def run(ctx) -> None:
    """GetDataProduct answers the name, description, glossary terms and asset items the create set,
    its one revision is what ListDataProductRevisions lists, and once deleted it is neither read
    nor revised: both answer ResourceNotFoundException.
    """
    dz = ctx.client("datazone")
    domain_id, project_id = _domain_with_project(ctx, dz)
    term_id = _enabled_term(ctx, dz, domain_id, project_id)
    asset_id = _inventory_asset(ctx, dz, domain_id, project_id)

    name = ctx.unique_name("sim2real-dp-")
    description = "Orders by region, refreshed nightly"
    made = dz.create_data_product(
        domainIdentifier=domain_id, owningProjectIdentifier=project_id, name=name,
        description=description, glossaryTerms=[term_id],
        items=[{"itemType": "ASSET", "identifier": asset_id}],
    )
    product_id = made["id"]
    ctx.on_cleanup(_teardown(
        lambda pid=product_id: dz.delete_data_product(domainIdentifier=domain_id, identifier=pid),
        "ResourceNotFoundException"))
    assert _ENTITY_ID.fullmatch(product_id), f"CreateDataProduct id has an unexpected shape: {product_id!r}"
    revision = made["revision"]
    assert isinstance(revision, str) and 1 <= len(revision) <= 64, (
        f"CreateDataProduct revision has an unexpected shape: {revision!r}")

    got = dz.get_data_product(domainIdentifier=domain_id, identifier=product_id)
    assert got["id"] == product_id and got["domainId"] == domain_id, (
        f"GetDataProduct answered another product: id matches={got['id'] == product_id}, "
        f"domain matches={got['domainId'] == domain_id}")
    assert got["owningProjectId"] == project_id, "GetDataProduct names a different owning project"
    assert got["name"] == name, f"GetDataProduct name is {got['name']!r}, expected {name!r}"
    assert got.get("description") == description, (
        f"GetDataProduct description is {got.get('description')!r}, expected {description!r}")
    assert got.get("glossaryTerms") == [term_id], (
        f"GetDataProduct carries {len(got.get('glossaryTerms') or [])} glossary term(s); "
        f"expected exactly the one term the create attached")
    items = got.get("items") or []
    assert [(i["itemType"], i["identifier"]) for i in items] == [("ASSET", asset_id)], (
        f"GetDataProduct items are {[(i.get('itemType'), _ENTITY_ID.fullmatch(i.get('identifier', '')) is not None) for i in items]!r}; "
        f"expected one ASSET item naming the created asset")
    assert got["revision"] == revision, (
        f"GetDataProduct revision is {got['revision']!r}, the create answered {revision!r}")

    revisions = [r["revision"] for r in _revisions(dz, domain_id, product_id)]
    assert revisions == [revision], (
        f"ListDataProductRevisions lists {revisions!r}; expected only the create's {revision!r}")

    dz.delete_data_product(domainIdentifier=domain_id, identifier=product_id)
    gone = _until_refused(lambda: dz.get_data_product(domainIdentifier=domain_id, identifier=product_id))
    want = ("ResourceNotFoundException", "Requested dataProduct cannot be found in domain")
    assert gone == want, f"GetDataProduct of the deleted product answered {gone!r}, expected {want!r}"
    revised = _until_refused(lambda: dz.create_data_product_revision(
        domainIdentifier=domain_id, identifier=product_id, name=name,
        items=[{"itemType": "ASSET", "identifier": asset_id}]))
    assert revised == want, (
        f"CreateDataProductRevision of the deleted product answered {revised!r}, expected {want!r}")


def _revisions(dz, domain_id, product_id):
    """Every revision ListDataProductRevisions pages out for one data product."""
    out, token = [], None
    while True:
        kwargs = {"domainIdentifier": domain_id, "identifier": product_id}
        if token:
            kwargs["nextToken"] = token
        page = dz.list_data_product_revisions(**kwargs)
        out.extend(page.get("items", []))
        token = page.get("nextToken")
        if not token:
            return out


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


def _enabled_term(ctx, dz, domain_id, project_id):
    """An ENABLED glossary term in a new ENABLED glossary of the project."""
    glossary_id = dz.create_glossary(
        domainIdentifier=domain_id, owningProjectIdentifier=project_id,
        name=ctx.unique_name("sim2real-dpgl-"), status="ENABLED")["id"]
    ctx.on_cleanup(_teardown(lambda: _disable_and_delete(
        dz.update_glossary, dz.delete_glossary, domain_id, glossary_id), "ResourceNotFoundException"))
    term_id = dz.create_glossary_term(
        domainIdentifier=domain_id, glossaryIdentifier=glossary_id,
        name=ctx.unique_name("sim2real-dpterm-"), status="ENABLED")["id"]
    ctx.on_cleanup(_teardown(lambda: _disable_and_delete(
        dz.update_glossary_term, dz.delete_glossary_term, domain_id, term_id), "ResourceNotFoundException"))
    assert _ENTITY_ID.fullmatch(term_id), f"CreateGlossaryTerm id has an unexpected shape: {term_id!r}"
    return term_id


def _disable_and_delete(update, delete, domain_id, identifier):
    """A glossary or term is deleted only once it is DISABLED."""
    update(domainIdentifier=domain_id, identifier=identifier, status="DISABLED")
    delete(domainIdentifier=domain_id, identifier=identifier)


def _inventory_asset(ctx, dz, domain_id, project_id):
    """One inventory asset of a form-less custom asset type owned by the project."""
    type_name = ctx.unique_name("Sim2realDpType").replace("-", "")
    dz.create_asset_type(domainIdentifier=domain_id, owningProjectIdentifier=project_id,
                         name=type_name, formsInput={})
    ctx.on_cleanup(_teardown(
        lambda: dz.delete_asset_type(domainIdentifier=domain_id, identifier=type_name),
        "ResourceNotFoundException"))
    asset_id = dz.create_asset(domainIdentifier=domain_id, owningProjectIdentifier=project_id,
                               name=ctx.unique_name("sim2real-dpasset-"), typeIdentifier=type_name)["id"]
    ctx.on_cleanup(_teardown(
        lambda: dz.delete_asset(domainIdentifier=domain_id, identifier=asset_id),
        "ResourceNotFoundException"))
    assert _ENTITY_ID.fullmatch(asset_id), f"CreateAsset id has an unexpected shape: {asset_id!r}"
    return asset_id


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
