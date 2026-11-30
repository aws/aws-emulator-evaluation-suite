"""search-text-finds-only-the-matching-asset-until-deleted."""
from __future__ import annotations

import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "search-text-finds-only-the-matching-asset-until-deleted"
GROUP = "search"
SERVICES = ["datazone"]

_DOMAIN_ID = re.compile(r"^dzd[-_][a-zA-Z0-9_-]{1,36}$")
_PLAIN_ID = re.compile(r"^[a-zA-Z0-9_-]{1,36}$")

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Principal": {"Service": "datazone.amazonaws.com"},
            "Action": ["sts:AssumeRole", "sts:TagSession"],
        }
    ],
}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _exec_role(ctx) -> str:
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-dzsr-role-")
    role = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return role["Role"]["Arn"]


def _domain_listed(dz, domain_id: str):
    """The domain's ListDomains status, or None once it no longer appears."""
    for page in dz.get_paginator("list_domains").paginate():
        for item in page["items"]:
            if item["id"] == domain_id:
                return item["status"]
    return None


def _delete_domain_and_wait(dz, domain_id: str) -> None:
    """Delete the domain and poll until it is gone, so its role outlives it."""
    try:
        dz.delete_domain(identifier=domain_id, skipDeletionCheck=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + 240
    while True:
        status = _domain_listed(dz, domain_id)
        if status in (None, "DELETED"):
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"domain still {status!r} after its delete")
        time.sleep(2)


def _domain(ctx, dz) -> str:
    role_arn = _exec_role(ctx)
    name = ctx.unique_name("sim2real-dzsr-")
    created = None
    for attempt in range(8):
        try:
            created = dz.create_domain(
                name=name, domainExecutionRole=role_arn, tags={"sim2real": CHECK}
            )
            break
        except ClientError as exc:
            # A freshly created role can take a few seconds before DataZone may assume it.
            if "assume role" not in exc.response["Error"].get("Message", "") or attempt == 7:
                raise
            time.sleep(2 * (attempt + 1))
    domain_id = created["id"]
    assert _DOMAIN_ID.match(domain_id), f"CreateDomain returned a {len(domain_id)}-char id of unexpected shape"
    ctx.on_cleanup(lambda did=domain_id: _delete_domain_and_wait(dz, did))
    deadline = time.monotonic() + 300
    while True:
        status = dz.get_domain(identifier=domain_id)["status"]
        if status == "AVAILABLE":
            return domain_id
        if status == "CREATION_FAILED" or time.monotonic() > deadline:
            raise AssertionError(f"domain did not become AVAILABLE; last status {status!r}")
        time.sleep(2)


def _project(ctx, dz, domain_id: str) -> str:
    project = dz.create_project(
        domainIdentifier=domain_id, name=ctx.unique_name("sim2real-dzsr-proj-")
    )
    project_id = project["id"]
    assert _PLAIN_ID.match(project_id), f"CreateProject returned a {len(project_id)}-char id of unexpected shape"
    ctx.on_cleanup(
        _teardown(
            lambda: dz.delete_project(
                domainIdentifier=domain_id, identifier=project_id, skipDeletionCheck=True
            ),
            "ResourceNotFoundException",
        )
    )
    return project_id


def _asset(ctx, dz, domain_id: str, project_id: str, type_name: str, name: str) -> str:
    asset_id = dz.create_asset(
        domainIdentifier=domain_id,
        name=name,
        typeIdentifier=type_name,
        owningProjectIdentifier=project_id,
        description="sim2real search subject",
    )["id"]
    assert _PLAIN_ID.match(asset_id), f"CreateAsset returned a {len(asset_id)}-char id of unexpected shape"
    ctx.on_cleanup(
        _teardown(
            lambda: dz.delete_asset(domainIdentifier=domain_id, identifier=asset_id),
            "ResourceNotFoundException",
        )
    )
    return asset_id


def _hits(dz, domain_id: str, project_id: str, text: str) -> set:
    """Asset ids that a project-scoped full-text search for ``text`` returns."""
    ids = set()
    kwargs = {
        "domainIdentifier": domain_id,
        "owningProjectIdentifier": project_id,
        "searchScope": "ASSET",
        "searchText": text,
    }
    while True:
        page = dz.search(**kwargs)
        ids.update(i["assetItem"]["identifier"] for i in page["items"] if "assetItem" in i)
        if not page.get("nextToken"):
            return ids
        kwargs["nextToken"] = page["nextToken"]


def _until(read, want, what: str, budget_s: float = 180.0):
    """Poll ``read()`` until it equals ``want``; the search index is eventually consistent."""
    deadline = time.monotonic() + budget_s
    while True:
        got = read()
        if got == want:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: last read {got!r}, expected {want!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Full-text search returns only the assets whose names hold the term, nothing for a
    term no asset holds, and stops returning an asset once it is deleted.
    """
    dz = ctx.client("datazone")
    domain_id = _domain(ctx, dz)
    project_id = _project(ctx, dz, domain_id)
    type_name = ctx.unique_name("Sim2realSearchType")
    dz.create_asset_type(
        domainIdentifier=domain_id,
        name=type_name,
        formsInput={},
        owningProjectIdentifier=project_id,
    )
    ctx.on_cleanup(
        _teardown(
            lambda: dz.delete_asset_type(domainIdentifier=domain_id, identifier=type_name),
            "ResourceNotFoundException",
        )
    )
    marigold = _asset(ctx, dz, domain_id, project_id, type_name, "quarterly marigold ledger")
    heron = _asset(ctx, dz, domain_id, project_id, type_name, "quarterly heron ledger")

    _until(lambda: _hits(dz, domain_id, project_id, "marigold"), {marigold},
           "search for 'marigold' never returned exactly its asset")
    _until(lambda: _hits(dz, domain_id, project_id, "quarterly"), {marigold, heron},
           "search for the shared term never returned both assets")
    _until(lambda: _hits(dz, domain_id, project_id, "heron"), {heron},
           "search for 'heron' never returned exactly its asset")
    unheld = _hits(dz, domain_id, project_id, "zinnia")
    assert unheld == set(), f"a term no asset holds returned {len(unheld)} assets"

    dz.delete_asset(domainIdentifier=domain_id, identifier=marigold)
    gone = _refusal(lambda: dz.get_asset(domainIdentifier=domain_id, identifier=marigold))
    assert gone == (
        "ResourceNotFoundException",
        "The given Asset doesn't exist. Try creating Asset before accessing it.",
    ), f"reading the deleted asset gave {gone!r}"
    _until(lambda: _hits(dz, domain_id, project_id, "quarterly"), {heron},
           "after the delete the shared term still returned the deleted asset")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
