"""search-types-lists-own-types-until-asset-type-deleted."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'search-types-lists-own-types-until-asset-type-deleted'
GROUP = 'search'
SERVICES = ['datazone', 'iam']

_DATAZONE_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "datazone.amazonaws.com"},
        "Action": ["sts:AssumeRole", "sts:TagSession", "sts:SetContext"],
    }],
}
_GONE_DOMAIN = ("ResourceNotFoundException", "AccessDeniedException")
_DOMAIN_ID = re.compile(r"^dzd[-_][a-zA-Z0-9_-]{1,36}$")
_PROJECT_ID = re.compile(r"^[a-zA-Z0-9_-]{1,36}$")


def _wait_s(ctx, cap_s: float, reserve_s: float = 60.0) -> float:
    """A wait bound: at most ``cap_s``, inside what the runner leaves, never under 20 s."""
    left = ctx.time_left()
    if left is None:
        return cap_s
    return max(20.0, min(cap_s, left - reserve_s))


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _delete_role(iam, name: str) -> None:
    try:
        iam.delete_role(RoleName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise


def _domain_gone(dz, domain_id: str) -> bool:
    try:
        status = dz.get_domain(identifier=domain_id)["status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] in _GONE_DOMAIN:
            return True
        raise
    return status == "DELETED"


def _delete_domain(dz, domain_id: str, budget_s: float) -> None:
    """Delete the domain with everything in it, then wait until reads no longer find it."""
    try:
        dz.delete_domain(identifier=domain_id, skipDeletionCheck=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + budget_s
    while True:
        if _domain_gone(dz, domain_id):
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"domain still readable {budget_s:.0f}s after DeleteDomain")
        time.sleep(2)


def _create_domain(ctx, dz, iam) -> str:
    role = ctx.unique_name("sim2real-behav-dzst-exec-")
    arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(_DATAZONE_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda: _delete_role(iam, role))
    name = ctx.unique_name("sim2real-behav-dzst-dom-")
    # A new execution role is refused until IAM propagates it to the service.
    for attempt in range(8):
        try:
            domain_id = dz.create_domain(
                name=name, domainExecutionRole=arn, tags={"sim2real": CHECK}
            )["id"]
            break
        except ClientError as exc:
            if attempt == 7 or exc.response["Error"]["Code"] not in (
                "ValidationException", "AccessDeniedException"
            ):
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(lambda: _delete_domain(dz, domain_id, _wait_s(ctx, 600.0, 10.0)))
    assert _DOMAIN_ID.match(domain_id), f"CreateDomain returned an id of {len(domain_id)} chars off the dzd- shape"
    deadline = time.monotonic() + _wait_s(ctx, 300.0)
    while True:
        status = dz.get_domain(identifier=domain_id)["status"]
        if status == "AVAILABLE":
            return domain_id
        assert status == "CREATING", f"domain reached {status!r} instead of AVAILABLE"
        if time.monotonic() > deadline:
            raise AssertionError("domain still CREATING when the wait ran out")
        time.sleep(2)


def _retire_form_type(dz, domain_id: str, project_id: str, form: str, model: str) -> None:
    """A form type is deletable only once a DISABLED revision of it exists."""
    dz.create_form_type(
        domainIdentifier=domain_id, name=form, model={"smithy": model},
        owningProjectIdentifier=project_id, status="DISABLED",
    )
    dz.delete_form_type(domainIdentifier=domain_id, formTypeIdentifier=form)


def _custom_types(dz, domain_id: str, scope: str) -> list:
    """Every non-managed type of ``scope`` the domain's type search returns, across pages."""
    items, token = [], None
    while True:
        kw = {"nextToken": token} if token else {}
        page = dz.search_types(
            domainIdentifier=domain_id, searchScope=scope, managed=False, maxResults=50, **kw
        )
        items.extend(page["items"])
        token = page.get("nextToken")
        if not token:
            return items


def _poll_search(ctx, dz, domain_id: str, scope: str, key: str, name: str, present: bool):
    """Poll the type search until ``name`` is found (or, with present False, no longer found)."""
    deadline = time.monotonic() + _wait_s(ctx, 240.0, 120.0)
    while True:
        hits = [i[key] for i in _custom_types(dz, domain_id, scope)
                if key in i and i[key].get("name") == name]
        if bool(hits) == present:
            return hits
        if time.monotonic() > deadline:
            raise AssertionError(
                f"{scope} search {'never found' if present else 'still returns'} {name!r}: {hits!r}"
            )
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A type search in a domain returns its custom form type and the asset type built on it with
    their owning project and revision, and stops returning the asset type once it is deleted.

    Reference: https://docs.aws.amazon.com/datazone/latest/APIReference/API_SearchTypes.html
    """
    dz = ctx.client("datazone")
    iam = ctx.client("iam")
    domain_id = _create_domain(ctx, dz, iam)

    project_id = dz.create_project(
        domainIdentifier=domain_id, name=ctx.unique_name("sim2real-behav-dzst-proj-")
    )["id"]
    ctx.on_cleanup(_teardown(
        lambda: dz.delete_project(domainIdentifier=domain_id, identifier=project_id,
                                  skipDeletionCheck=True),
        "ResourceNotFoundException",
    ))
    assert _PROJECT_ID.match(project_id), "CreateProject returned an id off the project id shape"
    form = ctx.unique_name("sim2real_behav_dzst_form_").replace("-", "_")
    model = f"structure {form} {{\n    region: smithy.api#String\n    days: smithy.api#Integer\n}}"
    created_form = dz.create_form_type(
        domainIdentifier=domain_id, name=form, model={"smithy": model},
        owningProjectIdentifier=project_id, status="ENABLED",
    )
    form_rev = created_form["revision"]
    ctx.on_cleanup(_teardown(
        lambda: _retire_form_type(dz, domain_id, project_id, form, model),
        "ResourceNotFoundException",
    ))
    asset_type = ctx.unique_name("sim2real_behav_dzst_type_").replace("-", "_")
    created_type = dz.create_asset_type(
        domainIdentifier=domain_id, name=asset_type, owningProjectIdentifier=project_id,
        formsInput={"retention": {"typeIdentifier": form, "typeRevision": form_rev,
                                  "required": True}},
    )
    ctx.on_cleanup(_teardown(
        lambda: dz.delete_asset_type(domainIdentifier=domain_id, identifier=asset_type),
        "ResourceNotFoundException",
    ))
    type_rev = created_type["revision"]
    assert isinstance(type_rev, str) and 1 <= len(type_rev) <= 64, f"CreateAssetType revision {type_rev!r}"

    form_hit = _poll_search(ctx, dz, domain_id, "FORM_TYPE", "formTypeItem", form, True)
    assert len(form_hit) == 1, f"form search returned {len(form_hit)} entries named {form!r}"
    got = form_hit[0]
    assert (got["domainId"], got["revision"], got.get("owningProjectId"), got.get("status")) == (
        domain_id, form_rev, project_id, "ENABLED"
    ), f"form search entry disagrees with CreateFormType: {got!r}"

    type_hit = _poll_search(ctx, dz, domain_id, "ASSET_TYPE", "assetTypeItem", asset_type, True)
    assert len(type_hit) == 1, f"asset type search returned {len(type_hit)} entries"
    got = type_hit[0]
    assert (got["domainId"], got.get("owningProjectId"), got["revision"]) == (
        domain_id, project_id, type_rev
    ), (
        f"asset type search entry disagrees with CreateAssetType: {got!r}"
    )
    forms = got.get("formsOutput", {})
    # AWS attaches its common-details form to every asset type beside the declared ones.
    assert set(forms) == {"AssetCommonDetailsForm", "retention"}, (
        f"asset type search lists forms {sorted(forms)!r}"
    )
    assert (forms["retention"]["typeName"], forms["retention"]["typeRevision"],
            forms["retention"].get("required")) == (form, form_rev, True), (
        f"the asset type's form entry is {forms['retention']!r}"
    )

    dz.delete_asset_type(domainIdentifier=domain_id, identifier=asset_type)
    _poll_search(ctx, dz, domain_id, "ASSET_TYPE", "assetTypeItem", asset_type, False)
    still = _poll_search(ctx, dz, domain_id, "FORM_TYPE", "formTypeItem", form, True)
    assert len(still) == 1, f"deleting the asset type changed the form search: {still!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
