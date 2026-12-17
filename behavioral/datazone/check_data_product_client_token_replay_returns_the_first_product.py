"""data-product-client-token-replay-returns-the-first-product."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "data-product-client-token-replay-returns-the-first-product"
GROUP = "idempotency"
SERVICES = ["datazone"]

_DOMAIN_ID = re.compile(r"dzd[-_][a-zA-Z0-9_-]{1,36}")
_ENTITY_ID = re.compile(r"[a-zA-Z0-9_-]{1,36}")


@tags("axis:happy-path", "cap:c2", "concern:representation", "concern:negative-classes",
      "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """CreateDataProduct repeated with its client token answers the first product and adds no
    second one: once a later product is indexed Search finds one of that name, it keeps one
    revision, a fresh token is refused with ConflictException, and the name is free once it is deleted.
    """
    dz = ctx.client("datazone")
    domain_id, project_id = _domain_with_project(ctx, dz)
    asset_id = _inventory_asset(ctx, dz, domain_id, project_id)

    name = ctx.unique_name("sim2real-dptok-")
    request = {
        "domainIdentifier": domain_id, "owningProjectIdentifier": project_id, "name": name,
        "description": "Weekly shipment totals",
        "items": [{"itemType": "ASSET", "identifier": asset_id}],
        "clientToken": ctx.unique_name("dp-token-"),
    }
    first = dz.create_data_product(**request)
    product_id = first["id"]
    ctx.on_cleanup(_teardown(
        lambda pid=product_id: dz.delete_data_product(domainIdentifier=domain_id, identifier=pid),
        "ResourceNotFoundException"))
    assert _ENTITY_ID.fullmatch(product_id), f"CreateDataProduct id has an unexpected shape: {product_id!r}"
    assert isinstance(first["revision"], str) and 1 <= len(first["revision"]) <= 64, (
        f"CreateDataProduct revision has an unexpected shape: {first['revision']!r}")

    replay = dz.create_data_product(**request)
    if replay["id"] != product_id:
        ctx.on_cleanup(_teardown(
            lambda pid=replay["id"]: dz.delete_data_product(domainIdentifier=domain_id, identifier=pid),
            "ResourceNotFoundException"))
    assert replay["id"] == product_id, "the replayed CreateDataProduct answered a different product id"
    assert (replay["revision"], replay["name"]) == (first["revision"], name), (
        f"the replay answered revision/name {(replay['revision'], replay['name'] == name)!r}, "
        f"the first create answered revision {first['revision']!r}")

    later_name = ctx.unique_name("sim2real-dplater-")
    later_id = dz.create_data_product(
        domainIdentifier=domain_id, owningProjectIdentifier=project_id, name=later_name,
        clientToken=ctx.unique_name("dp-token-later-"))["id"]
    ctx.on_cleanup(_teardown(
        lambda: dz.delete_data_product(domainIdentifier=domain_id, identifier=later_id),
        "ResourceNotFoundException"))
    assert _ENTITY_ID.fullmatch(later_id) and later_id != product_id, (
        "the later CreateDataProduct answered a malformed or repeated id")

    listed = _project_products(dz, domain_id, project_id, later_id)
    assert later_id in listed, "Search never listed the product created after the replay"
    found = sorted(pid for pid, pname in listed.items() if pname == name)
    assert found == [product_id], (
        f"Search finds {len(found)} data product(s) named as created; expected only the first one")
    revisions = [r["revision"] for r in _revisions(dz, domain_id, product_id)]
    assert revisions == [first["revision"]], (
        f"ListDataProductRevisions lists {revisions!r}; expected only {first['revision']!r}")

    fresh = dict(request, clientToken=ctx.unique_name("dp-token-other-"))
    refused = _refusal(lambda: dz.create_data_product(**fresh), ctx, dz, domain_id)
    want = ("ConflictException", f"Conflict with dataProduct {product_id}")
    assert refused == want, f"a second product of the same name answered {refused!r}, expected {want!r}"

    dz.delete_data_product(domainIdentifier=domain_id, identifier=product_id)
    reused = dz.create_data_product(**dict(request, clientToken=ctx.unique_name("dp-token-reuse-")))
    ctx.on_cleanup(_teardown(
        lambda pid=reused["id"]: dz.delete_data_product(domainIdentifier=domain_id, identifier=pid),
        "ResourceNotFoundException"))
    assert _ENTITY_ID.fullmatch(reused["id"]) and reused["id"] not in (product_id, later_id), (
        "a create of the freed name answered a malformed or earlier product id")
    assert reused["name"] == name, f"a create of the freed name answered name {reused['name']!r}"


def _refusal(call, ctx, dz, domain_id):
    """(code, message) of the error ``call`` raises; a success is torn down and fails the check."""
    try:
        made = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    ctx.on_cleanup(_teardown(
        lambda pid=made["id"]: dz.delete_data_product(domainIdentifier=domain_id, identifier=pid),
        "ResourceNotFoundException"))
    raise AssertionError("expected a refusal, but the create succeeded and made another product")


def _project_products(dz, domain_id, project_id, wanted_id, budget_s=120.0):
    """{id: name} of every data product Search lists for the project, polled until ``wanted_id`` shows."""
    deadline = time.monotonic() + budget_s
    while True:
        listed, token = {}, None
        while True:
            kwargs = {"domainIdentifier": domain_id, "owningProjectIdentifier": project_id,
                      "searchScope": "DATA_PRODUCT", "maxResults": 50}
            if token:
                kwargs["nextToken"] = token
            page = dz.search(**kwargs)
            for item in page.get("items", []):
                product = item.get("dataProductItem")
                if product:
                    listed[product["id"]] = product.get("name")
            token = page.get("nextToken")
            if not token:
                break
        if wanted_id in listed or time.monotonic() > deadline:
            return listed
        time.sleep(2)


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
