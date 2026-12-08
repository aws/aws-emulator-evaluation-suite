"""governed-term-carries-into-published-asset-listing."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "governed-term-carries-into-published-asset-listing"
GROUP = "governance"
SERVICES = ["datazone"]

_TAG = {"sim2real": CHECK}
_DOMAIN_ID = r"dzd[-_][a-zA-Z0-9_-]{1,36}"
_ENTITY_ID = r"[a-zA-Z0-9_-]{1,36}"
_UNIT_ID = r"[a-z0-9_\-]{1,256}"


def _shaped(value, pattern, what):
    """``value`` once it matches the model's pattern for ``what``; raise otherwise."""
    assert isinstance(value, str) and re.fullmatch(pattern, value), (
        f"{what} {value!r} does not match {pattern}")
    return value
_TERM_SUMMARY = "Rows hold payment card numbers"


def _teardown(undo, *not_found):
    """A cleanup running ``undo()``: only the named not-found codes mean it is already gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _budget(ctx, floor_s, cap_s):
    left = ctx.time_left()
    return cap_s if left is None else max(floor_s, min(cap_s, left - 30))


def _wait_for(ctx, read, done, what, *, floor_s=30, cap_s=300):
    """Re-read until ``done(value)``; raise naming the last value when the budget runs out."""
    deadline = time.monotonic() + _budget(ctx, floor_s, cap_s)
    delay = 1.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached; last read {value!r}")
        time.sleep(delay)
        delay = min(2.0, delay * 1.5)


def _gone(read, *codes):
    """A read for a wait-until-deleted: the error code once the resource is gone, else None."""

    def probe():
        try:
            read()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in codes:
                return exc.response["Error"]["Code"]
            raise
        return None

    return probe


def _service_role(ctx, iam, prefix):
    name = ctx.unique_name(prefix)
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "datazone.amazonaws.com"},
        "Action": ["sts:AssumeRole", "sts:TagSession", "sts:SetContext"]}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    return arn


def _v2_domain(ctx, dz, iam):
    """A V2 domain with its own roles and no single sign-on, deleted and awaited gone at the end."""
    exec_arn = _service_role(ctx, iam, "sim2real-dz-exec-")
    svc_arn = _service_role(ctx, iam, "sim2real-dz-svc-")
    name = ctx.unique_name("sim2real-dz-dom-")
    created = None
    for attempt in range(8):
        try:
            created = dz.create_domain(
                name=name, domainExecutionRole=exec_arn, serviceRole=svc_arn, domainVersion="V2",
                singleSignOn={"type": "DISABLED"}, tags=_TAG)
            break
        except ClientError as exc:
            # A just-created role is refused until IAM propagation reaches the service.
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))
    domain_id = created["id"]

    def delete_domain():
        dz.delete_domain(identifier=domain_id)
        _wait_for(ctx, _gone(lambda: dz.get_domain(identifier=domain_id),
                             "AccessDeniedException", "ResourceNotFoundException"),
                  bool, f"domain {domain_id} gone", floor_s=20, cap_s=120)

    ctx.on_cleanup(_teardown(delete_domain, "ResourceNotFoundException"))
    _shaped(domain_id, _DOMAIN_ID, "CreateDomain id")
    return _wait_for(ctx, lambda: dz.get_domain(identifier=domain_id),
                     lambda d: d["status"] in ("AVAILABLE", "CREATION_FAILED"), "domain AVAILABLE")


def _project(ctx, dz, domain_id):
    profile_id = dz.create_project_profile(domainIdentifier=domain_id, status="ENABLED",
                                           name=ctx.unique_name("sim2real-dz-prof-"))["id"]
    ctx.on_cleanup(_teardown(lambda: dz.delete_project_profile(
        domainIdentifier=domain_id, identifier=profile_id), "ResourceNotFoundException"))
    _shaped(profile_id, _ENTITY_ID, "CreateProjectProfile id")
    project = dz.create_project(domainIdentifier=domain_id, projectProfileId=profile_id,
                                name=ctx.unique_name("sim2real-dz-proj-"))
    project_id = project["id"]

    def delete_project():
        dz.delete_project(domainIdentifier=domain_id, identifier=project_id)
        _wait_for(ctx, _gone(lambda: dz.get_project(domainIdentifier=domain_id,
                                                    identifier=project_id),
                             "ResourceNotFoundException"),
                  bool, f"project {project_id} gone", floor_s=20, cap_s=120)

    ctx.on_cleanup(_teardown(delete_project, "ResourceNotFoundException"))
    _shaped(project_id, _ENTITY_ID, "CreateProject id")
    _wait_for(ctx, lambda: dz.get_project(domainIdentifier=domain_id, identifier=project_id),
              lambda p: p["environmentDeploymentDetails"]["overallDeploymentStatus"]
              in ("SUCCESSFUL", "FAILED_VALIDATION", "FAILED_DEPLOYMENT"), "project deployed")
    return project_id


def _grant(ctx, dz, domain_id, unit_id, project_id, policy, member):
    principal = {"project": {"projectDesignation": "OWNER", "projectIdentifier": project_id}}
    grant_id = dz.add_policy_grant(
        domainIdentifier=domain_id, entityType="DOMAIN_UNIT", entityIdentifier=unit_id,
        policyType=policy, principal=principal,
        detail={member: {"includeChildDomainUnits": False}})["grantId"]
    ctx.on_cleanup(_teardown(lambda: dz.remove_policy_grant(
        domainIdentifier=domain_id, entityType="DOMAIN_UNIT", entityIdentifier=unit_id,
        policyType=policy, principal=principal, grantIdentifier=grant_id),
        "ResourceNotFoundException"))


def _disabled_then_deleted(update, delete, domain_id, identifier):
    update(domainIdentifier=domain_id, identifier=identifier, status="DISABLED")
    delete(domainIdentifier=domain_id, identifier=identifier)


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A restricted term attached as a governed term to an asset reaches the asset's published
    listing as a governed term, at the asset revision the attachment produced, and not as an
    ordinary glossary term.
    """
    dz = ctx.client("datazone")
    iam = ctx.client("iam")
    domain = _v2_domain(ctx, dz, iam)
    assert domain["status"] == "AVAILABLE", f"domain status {domain['status']!r}"
    domain_id = domain["id"]
    root_unit = _shaped(domain["rootDomainUnitId"], _UNIT_ID, "GetDomain rootDomainUnitId")
    project_id = _project(ctx, dz, domain_id)
    for policy, member in (("CREATE_ASSET_TYPE", "createAssetType"),
                           ("CREATE_GLOSSARY", "createGlossary")):
        _grant(ctx, dz, domain_id, root_unit, project_id, policy, member)

    type_name = ctx.unique_name("sim2real_dz_type_").replace("-", "_")
    dz.create_asset_type(domainIdentifier=domain_id, name=type_name,
                         owningProjectIdentifier=project_id, formsInput={})
    ctx.on_cleanup(_teardown(lambda: dz.delete_asset_type(
        domainIdentifier=domain_id, identifier=type_name), "ResourceNotFoundException"))

    glossary_id = dz.create_glossary(
        domainIdentifier=domain_id, owningProjectIdentifier=project_id, status="ENABLED",
        name=ctx.unique_name("sim2real-dz-gloss-"), usageRestrictions=["ASSET_GOVERNED_TERMS"])["id"]
    ctx.on_cleanup(_teardown(lambda: _disabled_then_deleted(
        dz.update_glossary, dz.delete_glossary, domain_id, glossary_id),
        "ResourceNotFoundException"))
    _shaped(glossary_id, _ENTITY_ID, "CreateGlossary id")
    term_name = ctx.unique_name("sim2real-dz-term-")
    term_id = dz.create_glossary_term(
        domainIdentifier=domain_id, glossaryIdentifier=glossary_id, name=term_name,
        shortDescription=_TERM_SUMMARY, status="ENABLED")["id"]
    ctx.on_cleanup(_teardown(lambda: _disabled_then_deleted(
        dz.update_glossary_term, dz.delete_glossary_term, domain_id, term_id),
        "ResourceNotFoundException"))
    _shaped(term_id, _ENTITY_ID, "CreateGlossaryTerm id")

    asset_id = dz.create_asset(domainIdentifier=domain_id, typeIdentifier=type_name,
                               owningProjectIdentifier=project_id,
                               name=ctx.unique_name("sim2real-dz-asset-"))["id"]
    ctx.on_cleanup(_teardown(lambda: dz.delete_asset(
        domainIdentifier=domain_id, identifier=asset_id), "ResourceNotFoundException"))
    _shaped(asset_id, _ENTITY_ID, "CreateAsset id")

    dz.associate_governed_terms(domainIdentifier=domain_id, entityType="ASSET",
                                entityIdentifier=asset_id, governedGlossaryTerms=[term_id])
    asset = dz.get_asset(domainIdentifier=domain_id, identifier=asset_id)
    assert asset.get("governedGlossaryTerms") == [term_id], (
        f"asset governedGlossaryTerms {asset.get('governedGlossaryTerms')!r}, want the one term")
    assert not asset.get("glossaryTerms"), f"asset glossaryTerms {asset.get('glossaryTerms')!r}"

    change = dz.create_listing_change_set(domainIdentifier=domain_id, entityType="ASSET",
                                          entityIdentifier=asset_id, action="PUBLISH")
    listing_id = change["listingId"]
    ctx.on_cleanup(_teardown(lambda: dz.delete_listing(
        domainIdentifier=domain_id, identifier=listing_id), "ResourceNotFoundException"))
    _shaped(listing_id, _ENTITY_ID, "CreateListingChangeSet listingId")
    listing = _wait_for(ctx, lambda: dz.get_listing(domainIdentifier=domain_id,
                                                    identifier=listing_id),
                        lambda got: got["status"] in ("ACTIVE", "INACTIVE"), "listing ACTIVE")
    assert listing["status"] == "ACTIVE", f"listing status {listing['status']!r}"

    published = listing["item"]["assetListing"]
    assert published["assetId"] == asset_id, f"listing assetId {published['assetId']!r}"
    assert published["assetRevision"] == asset["revision"], (
        f"listing assetRevision {published['assetRevision']!r}, asset revision "
        f"{asset['revision']!r}")
    want = [{"name": term_name, "shortDescription": _TERM_SUMMARY}]
    assert published.get("governedGlossaryTerms") == want, (
        f"listing governedGlossaryTerms {published.get('governedGlossaryTerms')!r}, want {want!r}")
    assert not published.get("glossaryTerms"), (
        f"listing glossaryTerms {published.get('glossaryTerms')!r}, want none")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
