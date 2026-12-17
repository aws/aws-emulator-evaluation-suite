"""deleted-data-product-reads-and-revisions-rejected-not-found."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deleted-data-product-reads-and-revisions-rejected-not-found"
GROUP = "data-products"
SERVICES = ["datazone"]

# Identifier patterns the DataZone model declares for DomainId and for ProjectId, AssetId,
# DataProductId and ListingId.
DOMAIN_ID = re.compile(r"dzd[-_][a-zA-Z0-9_-]{1,36}")
ENTITY_ID = re.compile(r"[a-zA-Z0-9_-]{1,36}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """After DeleteDataProduct, reads and a new revision of it are refused as not found, while the asset
    it grouped stays readable and a second delete is refused too.

    Reference: https://docs.aws.amazon.com/datazone/latest/APIReference/API_DeleteDataProduct.html
    """
    iam = ctx.client("iam")
    dz = ctx.client("datazone")
    domain_id = _domain(ctx, iam, dz)
    project_id = _project(ctx, dz, domain_id)
    type_name = _asset_type(ctx, dz, domain_id, project_id)
    asset_id = _asset(ctx, dz, domain_id, project_id, type_name, "invoices")

    name = ctx.unique_name("sim2real-dp-")
    product_id = _product(ctx, dz, domain_id, project_id, name, [asset_id])["id"]
    assert product_id != asset_id, "the data product carries its asset's id"
    before = dz.get_data_product(domainIdentifier=domain_id, identifier=product_id)
    assert before["name"] == name, f"the live data product read name {before['name']!r}"

    dz.delete_data_product(domainIdentifier=domain_id, identifier=product_id)

    gone = "Requested dataProduct cannot be found in domain"
    got = _refusal(lambda: dz.get_data_product(domainIdentifier=domain_id, identifier=product_id))
    assert got == ("ResourceNotFoundException", gone), f"GetDataProduct after delete gave {got!r}"
    got = _refusal(
        lambda: dz.create_data_product_revision(
            domainIdentifier=domain_id,
            identifier=product_id,
            name=name,
            items=[{"itemType": "ASSET", "identifier": asset_id}],
        )
    )
    assert got == ("ResourceNotFoundException", gone), f"a revision of the deleted data product gave {got!r}"
    got = _refusal(lambda: dz.list_data_product_revisions(domainIdentifier=domain_id, identifier=product_id))
    assert got == ("ResourceNotFoundException", gone), f"listing revisions after delete gave {got!r}"
    got = _refusal(lambda: dz.delete_data_product(domainIdentifier=domain_id, identifier=product_id))
    assert got == ("ResourceNotFoundException", gone), f"a second delete gave {got!r}"

    kept = dz.get_asset(domainIdentifier=domain_id, identifier=asset_id)
    assert kept["id"] == asset_id and kept["typeIdentifier"] == type_name, (
        f"the grouped asset reads type {kept.get('typeIdentifier')!r} after its data product was deleted"
    )


# ===== helpers =====
def _shaped(value, pattern, what):
    """``value`` once it is a string matching the model's identifier pattern for ``what``."""
    assert isinstance(value, str) and pattern.fullmatch(value), (
        f"the {what} id is not a match for {pattern.pattern!r} ({type(value).__name__} of {len(str(value))} chars)"
    )
    return value


def _teardown(undo, *not_found):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn):
    """``(code, message)`` of the error ``fn`` raises; a call that succeeds fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _drop_domain(dz, domain_id, budget_s=600.0):
    """Delete the domain, then wait until no live domain carries its id, so its role outlives it."""
    dz.delete_domain(identifier=domain_id, skipDeletionCheck=True)
    deadline = time.monotonic() + budget_s
    while True:
        live = [
            d["status"]
            for page in dz.get_paginator("list_domains").paginate()
            for d in page["items"]
            if d["id"] == domain_id and d["status"] != "DELETED"
        ]
        if not live:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"domain delete still {live[0]!r} after {budget_s:.0f} s")
        time.sleep(2)


def _domain(ctx, iam, dz):
    """A new domain run by an execution role the check owns; returns its id once AVAILABLE."""
    role_name = ctx.unique_name("sim2real-dzexec-")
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
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    name = ctx.unique_name("sim2real-dzd-")
    domain_id = None
    for attempt in range(8):
        try:
            domain_id = dz.create_domain(
                name=name, domainExecutionRole=role_arn, tags={"sim2real": CHECK}
            )["id"]
            break
        except ClientError as exc:
            err = exc.response["Error"]
            # IAM propagation: the fresh role is not assumable for a few seconds.
            if attempt == 7 or err["Code"] != "AccessDeniedException" or "assume" not in err["Message"]:
                raise
            time.sleep(min(2**attempt, 16))
    ctx.on_cleanup(_teardown(lambda: _drop_domain(dz, domain_id), "ResourceNotFoundException"))
    _shaped(domain_id, DOMAIN_ID, "domain")
    deadline = time.monotonic() + 300
    while True:
        status = dz.get_domain(identifier=domain_id)["status"]
        if status == "AVAILABLE":
            return domain_id
        assert status == "CREATING" and time.monotonic() < deadline, f"domain reached {status!r}"
        time.sleep(2)


def _first_write(call):
    """The domain's first write, retried while DataZone cannot yet assume the new execution role."""
    for attempt in range(8):
        try:
            return call()
        except ClientError as exc:
            err = exc.response["Error"]
            if attempt == 7 or err["Code"] != "AccessDeniedException" or "AssumeRole" not in err["Message"]:
                raise
            time.sleep(min(2**attempt, 16))
    raise AssertionError("unreachable")


def _project(ctx, dz, domain_id):
    """A project to own the check's assets and data products."""
    name = ctx.unique_name("sim2real-dzp-")
    project_id = _first_write(lambda: dz.create_project(domainIdentifier=domain_id, name=name))["id"]
    ctx.on_cleanup(
        _teardown(
            lambda: dz.delete_project(domainIdentifier=domain_id, identifier=project_id, skipDeletionCheck=True),
            "ResourceNotFoundException",
        )
    )
    return _shaped(project_id, ENTITY_ID, "project")


def _asset_type(ctx, dz, domain_id, project_id):
    """A form-free custom asset type; its name is what assets reference."""
    name = ctx.unique_name("Sim2realDpType")
    dz.create_asset_type(domainIdentifier=domain_id, owningProjectIdentifier=project_id, name=name, formsInput={})
    ctx.on_cleanup(
        _teardown(lambda: dz.delete_asset_type(domainIdentifier=domain_id, identifier=name), "ResourceNotFoundException")
    )
    return name


def _asset(ctx, dz, domain_id, project_id, type_name, label):
    """An inventory asset of the check's own type; returns its id."""
    asset_id = dz.create_asset(
        domainIdentifier=domain_id,
        owningProjectIdentifier=project_id,
        typeIdentifier=type_name,
        name=ctx.unique_name(f"sim2real-{label}-"),
    )["id"]
    ctx.on_cleanup(
        _teardown(lambda: dz.delete_asset(domainIdentifier=domain_id, identifier=asset_id), "ResourceNotFoundException")
    )
    return _shaped(asset_id, ENTITY_ID, "asset")


def _product(ctx, dz, domain_id, project_id, name, asset_ids):
    """A data product grouping ``asset_ids``; returns the create response once it reads CREATED."""
    made = dz.create_data_product(
        domainIdentifier=domain_id,
        owningProjectIdentifier=project_id,
        name=name,
        items=[{"itemType": "ASSET", "identifier": a} for a in asset_ids],
    )
    product_id = made["id"]
    ctx.on_cleanup(
        _teardown(
            lambda: dz.delete_data_product(domainIdentifier=domain_id, identifier=product_id),
            "ResourceNotFoundException",
        )
    )
    _shaped(product_id, ENTITY_ID, "data product")
    deadline = time.monotonic() + 120
    while True:
        status = dz.get_data_product(domainIdentifier=domain_id, identifier=product_id)["status"]
        if status == "CREATED":
            return made
        assert status == "CREATING" and time.monotonic() < deadline, f"data product reached {status!r}"
        time.sleep(2)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
