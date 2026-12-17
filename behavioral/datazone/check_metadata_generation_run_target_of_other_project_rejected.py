"""metadata-generation-run-target-of-other-project-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "metadata-generation-run-target-of-other-project-rejected"
GROUP = "metadata-generation"
SERVICES = ["datazone"]

_ACTIVE = ("SUBMITTED", "IN_PROGRESS")
_DOMAIN_ID = re.compile(r"dzd[-_][a-zA-Z0-9_-]{1,36}")
_ENTITY_ID = re.compile(r"[a-zA-Z0-9_-]{1,36}")
_SERVICE_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "datazone.amazonaws.com"},
        "Action": ["sts:AssumeRole", "sts:TagSession", "sts:SetContext"],
    }],
}
_OTHER_PROJECT = ("Target entity is in a different project from your input project, try start "
                  "metadata generation run from the same project which owns the target entity")


def _undo_unless_gone(undo, *gone_codes: str):
    """Wrap ``undo`` for cleanup: the resource's own not-found codes pass, any other error raises."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return call


def _refusal_of(fn):
    """The ``(code, message)`` a refused ``fn`` answers; an accepted call fails the check."""
    try:
        accepted = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, got an accepted call: {accepted!r}")


def _domain_listed(dz, domain_id: str) -> bool:
    return any(d["id"] == domain_id
               for page in dz.get_paginator("list_domains").paginate() for d in page["items"])


def _remove_domain(dz, domain_id: str) -> None:
    """Delete the domain with its contents; return once it is no longer listed."""
    dz.delete_domain(identifier=domain_id, skipDeletionCheck=True)
    deadline = time.monotonic() + 300
    while _domain_listed(dz, domain_id):
        if time.monotonic() > deadline:
            raise AssertionError("domain still listed 300 s after DeleteDomain")
        time.sleep(2)


def _make_domain(ctx, dz) -> str:
    """An AVAILABLE domain and its execution role, both removed after the check."""
    iam = ctx.client("iam")
    role = ctx.unique_name("sim2real-dzown-")
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(_SERVICE_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_undo_unless_gone(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    domain_name = ctx.unique_name("sim2real-dzown-")
    for attempt in range(10):
        try:
            domain_id = dz.create_domain(
                name=domain_name, domainExecutionRole=role_arn, tags={"sim2real": CHECK})["id"]
            break
        except ClientError as exc:
            # the brand-new role is not assumable until IAM propagates it
            err = exc.response["Error"]
            if not (err["Code"] == "AccessDeniedException"
                    and err.get("Message", "").startswith("Unable to assume role")) or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    assert _DOMAIN_ID.fullmatch(domain_id), f"CreateDomain answered id {domain_id!r}, not a domain id"
    ctx.on_cleanup(_undo_unless_gone(lambda: _remove_domain(dz, domain_id), "ResourceNotFoundException"))
    deadline = time.monotonic() + 300
    while True:
        status = dz.get_domain(identifier=domain_id)["status"]
        if status != "CREATING" or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert status == "AVAILABLE", f"domain reached {status!r} rather than 'AVAILABLE'"
    return domain_id


def _project(ctx, dz, domain_id: str) -> str:
    project_id = dz.create_project(domainIdentifier=domain_id,
                                   name=ctx.unique_name("sim2real-dzown-"))["id"]
    assert _ENTITY_ID.fullmatch(project_id), f"CreateProject answered id {project_id!r}, not a project id"
    ctx.on_cleanup(_undo_unless_gone(
        lambda: dz.delete_project(domainIdentifier=domain_id, identifier=project_id),
        "ResourceNotFoundException"))
    return project_id


def _finish(dz, domain_id: str, run_id: str) -> str:
    """Stop an active run and wait until it is no longer active."""
    status = dz.get_metadata_generation_run(domainIdentifier=domain_id, identifier=run_id)["status"]
    if status in _ACTIVE:
        dz.cancel_metadata_generation_run(domainIdentifier=domain_id, identifier=run_id)
    deadline = time.monotonic() + 120
    while status in _ACTIVE:
        if time.monotonic() > deadline:
            raise AssertionError(f"run still {status!r} two minutes after the cancel")
        time.sleep(2)
        status = dz.get_metadata_generation_run(domainIdentifier=domain_id, identifier=run_id)["status"]
    return status


def _runs_by_project(dz, domain_id: str) -> dict:
    pages = dz.get_paginator("list_metadata_generation_runs").paginate(domainIdentifier=domain_id)
    return {r["id"]: r["owningProjectId"] for page in pages for r in page["items"]}


def _settled_to(read, want, what: str, budget_s: float = 60.0):
    """Poll ``read()`` until it equals ``want``; a listing may trail the write it reports."""
    deadline = time.monotonic() + budget_s
    while True:
        got = read()
        if got == want:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: still {got!r} after {budget_s:.0f} s, expected {want!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A metadata generation run started from a project that does not own the target asset is
    refused with ValidationException; started from the owning project it runs.
    """
    dz = ctx.client("datazone")
    domain_id = _make_domain(ctx, dz)
    owner = _project(ctx, dz, domain_id)
    bystander = _project(ctx, dz, domain_id)
    assert owner != bystander, f"two CreateProject calls answered the same id {owner!r}"
    table = {
        "catalogId": ctx.account, "region": ctx.region, "databaseName": "fleet",
        "tableName": "vehicles",
        "tableArn": f"arn:aws:glue:{ctx.region}:{ctx.account}:table/fleet/vehicles",
        "columns": [{"columnName": "vin", "dataType": "string"},
                    {"columnName": "model_year", "dataType": "int"}],
    }
    asset_id = dz.create_asset(
        domainIdentifier=domain_id, owningProjectIdentifier=owner, name="vehicles",
        typeIdentifier="amazon.datazone.GlueTableAssetType",
        formsInput=[{"formName": "GlueTableForm", "typeIdentifier": "amazon.datazone.GlueTableFormType",
                     "content": json.dumps(table)}])["id"]
    assert _ENTITY_ID.fullmatch(asset_id), f"CreateAsset answered id {asset_id!r}, not an asset id"
    ctx.on_cleanup(_undo_unless_gone(
        lambda: dz.delete_asset(domainIdentifier=domain_id, identifier=asset_id),
        "ResourceNotFoundException"))
    target = {"type": "ASSET", "identifier": asset_id}

    got = _refusal_of(lambda: dz.start_metadata_generation_run(
        domainIdentifier=domain_id, owningProjectIdentifier=bystander, target=target,
        types=["BUSINESS_NAMES"]))
    assert got == ("ValidationException", _OTHER_PROJECT), (
        f"starting from the non-owning project was answered {got!r}"
    )
    assert _runs_by_project(dz, domain_id) == {}, "the refused start left a run in the domain"

    run_id = dz.start_metadata_generation_run(
        domainIdentifier=domain_id, owningProjectIdentifier=owner, target=target,
        types=["BUSINESS_NAMES"])["id"]
    assert _ENTITY_ID.fullmatch(run_id), f"StartMetadataGenerationRun answered id {run_id!r}, not a run id"
    ctx.on_cleanup(_undo_unless_gone(lambda: _finish(dz, domain_id, run_id), "ResourceNotFoundException"))
    _settled_to(lambda: _runs_by_project(dz, domain_id), {run_id: owner},
                "the domain's runs by owning project")
    read = dz.get_metadata_generation_run(domainIdentifier=domain_id, identifier=run_id)
    assert (read["target"]["identifier"], read["types"]) == (asset_id, ["BUSINESS_NAMES"]), (
        f"the owner's run reads back as target {read['target']!r} types {read['types']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
