"""metadata-generation-run-unminted-asset-revision-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "metadata-generation-run-unminted-asset-revision-rejected"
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


def _refused(fn):
    """``(code, message)`` of the error ``fn`` raises; a call that succeeds raises instead."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the request was expected to be refused but was accepted: {answer!r}")


def _listed_domain_ids(dz) -> set:
    return {d["id"] for page in dz.get_paginator("list_domains").paginate() for d in page["items"]}


def _delete_domain(dz, domain_id: str) -> None:
    """Delete the domain and wait until ListDomains stops reporting it, so its role outlives it."""
    dz.delete_domain(identifier=domain_id, skipDeletionCheck=True)
    deadline = time.monotonic() + 300
    while domain_id in _listed_domain_ids(dz):
        if time.monotonic() > deadline:
            raise AssertionError("the deleted domain was still listed after 300 s")
        time.sleep(2)


def _available_domain(ctx, dz) -> str:
    """A domain of this check's own, AVAILABLE, with an execution role it also owns."""
    iam = ctx.client("iam")
    role = ctx.unique_name("sim2real-dzrev-")
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(_SERVICE_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    name = ctx.unique_name("sim2real-dzrev-")
    for attempt in range(10):
        try:
            domain_id = dz.create_domain(
                name=name, domainExecutionRole=role_arn, tags={"sim2real": CHECK})["id"]
            break
        except ClientError as exc:
            # DataZone cannot assume a role IAM has not finished propagating
            err = exc.response["Error"]
            propagating = err["Code"] == "AccessDeniedException" and err.get(
                "Message", "").startswith("Unable to assume role")
            if not propagating or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    assert _DOMAIN_ID.fullmatch(domain_id), f"CreateDomain answered id {domain_id!r}, not a domain id"
    ctx.on_cleanup(_teardown(lambda: _delete_domain(dz, domain_id), "ResourceNotFoundException"))
    deadline = time.monotonic() + 300
    status = dz.get_domain(identifier=domain_id)["status"]
    while status == "CREATING" and time.monotonic() < deadline:
        time.sleep(2)
        status = dz.get_domain(identifier=domain_id)["status"]
    assert status == "AVAILABLE", f"the new domain settled as {status!r}, expected 'AVAILABLE'"
    return domain_id


def _table_form(ctx, columns: list) -> list:
    content = {
        "catalogId": ctx.account, "region": ctx.region, "databaseName": "warehouse",
        "tableName": "bins",
        "tableArn": f"arn:aws:glue:{ctx.region}:{ctx.account}:table/warehouse/bins",
        "columns": [{"columnName": c, "dataType": "string"} for c in columns],
    }
    return [{"formName": "GlueTableForm", "typeIdentifier": "amazon.datazone.GlueTableFormType",
             "content": json.dumps(content)}]


def _settle_run(dz, domain_id: str, run_id: str) -> str:
    """Cancel the run if it is still active and wait for it to leave the active states."""
    status = dz.get_metadata_generation_run(domainIdentifier=domain_id, identifier=run_id)["status"]
    if status in _ACTIVE:
        dz.cancel_metadata_generation_run(domainIdentifier=domain_id, identifier=run_id)
    deadline = time.monotonic() + 120
    while status in _ACTIVE:
        if time.monotonic() > deadline:
            raise AssertionError(f"metadata generation run still {status!r} 120 s after its cancel")
        time.sleep(2)
        status = dz.get_metadata_generation_run(domainIdentifier=domain_id, identifier=run_id)["status"]
    return status


def _start(dz, domain_id: str, project_id: str, asset_id: str, revision: str):
    return dz.start_metadata_generation_run(
        domainIdentifier=domain_id, owningProjectIdentifier=project_id,
        target={"type": "ASSET", "identifier": asset_id, "revision": revision},
        types=["BUSINESS_DESCRIPTIONS"])


def _run_ids(dz, domain_id: str) -> list:
    pages = dz.get_paginator("list_metadata_generation_runs").paginate(domainIdentifier=domain_id)
    return sorted(r["id"] for page in pages for r in page["items"])


def _until_equal(read, want, what: str, budget_s: float = 60.0):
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
    """A metadata generation run naming an asset revision not yet minted is refused with
    ResourceNotFoundException and starts nothing; once that revision exists the same request starts a run.
    """
    dz = ctx.client("datazone")
    domain_id = _available_domain(ctx, dz)
    project_id = dz.create_project(domainIdentifier=domain_id, name=ctx.unique_name("sim2real-dzrev-"))["id"]
    assert _ENTITY_ID.fullmatch(project_id), f"CreateProject answered id {project_id!r}, not a project id"
    ctx.on_cleanup(_teardown(lambda: dz.delete_project(domainIdentifier=domain_id, identifier=project_id),
                             "ResourceNotFoundException"))
    asset = dz.create_asset(
        domainIdentifier=domain_id, owningProjectIdentifier=project_id, name="bins",
        typeIdentifier="amazon.datazone.GlueTableAssetType", formsInput=_table_form(ctx, ["bin_id"]))
    asset_id = asset["id"]
    assert _ENTITY_ID.fullmatch(asset_id), f"CreateAsset answered id {asset_id!r}, not an asset id"
    ctx.on_cleanup(_teardown(lambda: dz.delete_asset(domainIdentifier=domain_id, identifier=asset_id),
                             "ResourceNotFoundException"))
    first = asset["revision"]
    assert first == "1", f"a new asset starts at revision {first!r}, expected '1'"

    got = _refused(lambda: _start(dz, domain_id, project_id, asset_id, "2"))
    expected = ("ResourceNotFoundException",
                "The given Asset doesn't exist. Try creating Asset before accessing it.")
    assert got == expected, f"revision 2 before it existed was answered {got!r}, expected {expected!r}"
    assert _run_ids(dz, domain_id) == [], "the refused request left a metadata generation run behind"

    control = _start(dz, domain_id, project_id, asset_id, first)["id"]
    assert _ENTITY_ID.fullmatch(control), f"the first run's id {control!r} is not a run id"
    ctx.on_cleanup(_teardown(lambda: _settle_run(dz, domain_id, control), "ResourceNotFoundException"))
    _settle_run(dz, domain_id, control)

    second = dz.create_asset_revision(
        domainIdentifier=domain_id, identifier=asset_id, name="bins",
        formsInput=_table_form(ctx, ["bin_id", "aisle"]))["revision"]
    assert second == "2", f"the asset's next revision is {second!r}, expected '2'"
    retried = _start(dz, domain_id, project_id, asset_id, "2")["id"]
    assert _ENTITY_ID.fullmatch(retried), f"the second run's id {retried!r} is not a run id"
    assert retried != control, f"both runs answered the same id {control!r}"
    ctx.on_cleanup(_teardown(lambda: _settle_run(dz, domain_id, retried), "ResourceNotFoundException"))
    detail = dz.get_metadata_generation_run(domainIdentifier=domain_id, identifier=retried)
    assert (detail["target"]["identifier"], detail["target"].get("revision")) == (asset_id, "2"), (
        f"the run after the revision was minted targets {detail['target']!r}"
    )
    _until_equal(lambda: _run_ids(dz, domain_id), sorted([control, retried]),
                 "the domain's metadata generation runs")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
