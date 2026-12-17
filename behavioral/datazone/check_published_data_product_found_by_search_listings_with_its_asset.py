"""published-data-product-found-by-search-listings-with-its-asset."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "published-data-product-found-by-search-listings-with-its-asset"
GROUP = "data-products"
SERVICES = ["datazone"]

# Identifier patterns the DataZone model declares for DomainId and for ProjectId, AssetId,
# DataProductId and ListingId.
DOMAIN_ID = re.compile(r"dzd[-_][a-zA-Z0-9_-]{1,36}")
ENTITY_ID = re.compile(r"[a-zA-Z0-9_-]{1,36}")


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Publishing a data product lists it ACTIVE in SearchListings while its asset's own listing stays
    INACTIVE and unlisted, reachable only through the product; an unpublished product stays unlisted.

    Reference: https://docs.aws.amazon.com/datazone/latest/userguide/publish-data-product.html
    """
    iam = ctx.client("iam")
    dz = ctx.client("datazone")
    domain_id = _domain(ctx, iam, dz)
    project_id = _project(ctx, dz, domain_id)
    type_name = _asset_type(ctx, dz, domain_id, project_id)
    asset_id = _asset(ctx, dz, domain_id, project_id, type_name, "shipments")
    idle_asset = _asset(ctx, dz, domain_id, project_id, type_name, "drafts")

    product_id = _product(ctx, dz, domain_id, project_id, ctx.unique_name("sim2real-dp-"), [asset_id])["id"]
    idle_id = _product(ctx, dz, domain_id, project_id, ctx.unique_name("sim2real-dpidle-"), [idle_asset])["id"]
    assert len({asset_id, idle_asset, product_id, idle_id}) == 4, "the assets and data products do not carry four distinct ids"

    change = dz.create_listing_change_set(
        domainIdentifier=domain_id, entityIdentifier=product_id, entityType="DATA_PRODUCT", action="PUBLISH"
    )
    listing_id = change["listingId"]
    ctx.on_cleanup(
        _teardown(lambda: dz.delete_listing(domainIdentifier=domain_id, identifier=listing_id), "ResourceNotFoundException")
    )
    _shaped(listing_id, ENTITY_ID, "data product listing")
    listing = _active_listing(dz, domain_id, listing_id)
    product = listing["item"]["dataProductListing"]
    assert (product["dataProductId"], product["dataProductRevision"], product["owningProjectId"]) == (
        product_id,
        "1",
        project_id,
    ), "the listing names another data product, revision or project"
    assert len(product["items"]) == 1, f"the listing groups {len(product['items'])} items, want the one asset"
    asset_listing_id = _shaped(product["items"][0]["listingId"], ENTITY_ID, "grouped asset listing")
    assert asset_listing_id != listing_id, "the grouped asset listing carries the data product listing's id"
    grouped = _settled_listing(dz, domain_id, asset_listing_id)
    assert grouped["status"] == "INACTIVE", (
        f"the asset listing the data product groups settled {grouped['status']!r}, want INACTIVE"
    )
    inner = grouped["item"]
    assert inner.get("assetListing", {}).get("assetId") == asset_id, (
        f"the grouped listing holds {sorted(inner)!r}, not a listing of the product's asset"
    )

    hits = _listed(dz, domain_id, listing_id)
    listed_products = {h["dataProductListing"]["entityId"] for h in hits if "dataProductListing" in h}
    listed_assets = {h["assetListing"]["entityId"] for h in hits if "assetListing" in h}
    assert listed_products == {product_id}, f"SearchListings lists {len(listed_products)} data products, want one"
    assert not listed_assets & {asset_id, idle_asset}, "an asset is listed apart from its data product"
    assert idle_id not in listed_products, "the unpublished data product was listed"
    found = next(h["dataProductListing"] for h in hits if "dataProductListing" in h)
    assert [i["listingId"] for i in found["items"]] == [asset_listing_id], (
        "the search hit groups other listings than GetListing reported"
    )


def _active_listing(dz, domain_id, listing_id, budget_s=180.0):
    """GetListing, polled until the listing is ACTIVE."""
    deadline = time.monotonic() + budget_s
    while True:
        listing = dz.get_listing(domainIdentifier=domain_id, identifier=listing_id)
        if listing["status"] == "ACTIVE":
            return listing
        assert listing["status"] == "CREATING" and time.monotonic() < deadline, f"listing reached {listing['status']!r}"
        time.sleep(2)


def _settled_listing(dz, domain_id, listing_id, budget_s=180.0):
    """GetListing, polled until the listing has left CREATING."""
    deadline = time.monotonic() + budget_s
    while True:
        listing = dz.get_listing(domainIdentifier=domain_id, identifier=listing_id)
        if listing["status"] != "CREATING":
            return listing
        assert time.monotonic() < deadline, "the grouped asset listing was still CREATING"
        time.sleep(2)


def _listed(dz, domain_id, listing_id, budget_s=180.0):
    """Every SearchListings hit in the domain, polled until ``listing_id`` is indexed."""
    deadline = time.monotonic() + budget_s
    while True:
        hits, token = [], None
        for _ in range(10):
            kwargs = {"nextToken": token} if token else {}
            page = dz.search_listings(domainIdentifier=domain_id, maxResults=50, **kwargs)
            hits.extend(page["items"])
            token = page.get("nextToken")
            if not token:
                break
        if any(h.get("dataProductListing", {}).get("listingId") == listing_id for h in hits):
            return hits
        assert time.monotonic() < deadline, f"SearchListings never returned the published listing; {len(hits)} hits"
        time.sleep(2)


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
