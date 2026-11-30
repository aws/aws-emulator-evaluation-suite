"""cancel-metadata-generation-run-unknown-run-rejected."""
from __future__ import annotations

import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cancel-metadata-generation-run-unknown-run-rejected"
GROUP = "metadata-generation"
SERVICES = ["datazone"]

_DOMAIN_ID = re.compile(r"^dzd[-_][a-zA-Z0-9_-]{1,36}$")
_PLAIN_ID = re.compile(r"^[a-zA-Z0-9_-]{1,36}$")
_TERMINAL = ("CANCELED", "SUCCEEDED", "FAILED", "PARTIALLY_SUCCEEDED")
_MISSING_RUN = ("ResourceNotFoundException", "Requested prediction cannot be found in domain")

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
    name = ctx.unique_name("sim2real-dzmg-role-")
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
    name = ctx.unique_name("sim2real-dzmg-")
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
    project_id = dz.create_project(
        domainIdentifier=domain_id, name=ctx.unique_name("sim2real-dzmg-proj-")
    )["id"]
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


def _table_asset(ctx, dz, domain_id: str, project_id: str) -> tuple[str, str]:
    """A Glue table asset described only by its catalog form; returns ``(id, revision)``."""
    database, table = ctx.unique_name("sim2real_db_"), ctx.unique_name("sim2real_tbl_")
    form = {
        "catalogId": ctx.account,
        "region": ctx.region,
        "databaseName": database,
        "tableName": table,
        "tableArn": f"arn:aws:glue:{ctx.region}:{ctx.account}:table/{database}/{table}",
        "columns": [
            {"columnName": "order_id", "dataType": "bigint"},
            {"columnName": "order_total", "dataType": "decimal(10,2)"},
            {"columnName": "placed_at", "dataType": "timestamp"},
        ],
    }
    asset = dz.create_asset(
        domainIdentifier=domain_id,
        name=ctx.unique_name("sim2real-dzmg-orders-"),
        typeIdentifier="amazon.datazone.GlueTableAssetType",
        owningProjectIdentifier=project_id,
        formsInput=[
            {
                "formName": "GlueTableForm",
                "typeIdentifier": "amazon.datazone.GlueTableFormType",
                "content": json.dumps(form),
            }
        ],
    )
    asset_id = asset["id"]
    assert _PLAIN_ID.match(asset_id), f"CreateAsset returned a {len(asset_id)}-char id of unexpected shape"
    ctx.on_cleanup(
        _teardown(
            lambda: dz.delete_asset(domainIdentifier=domain_id, identifier=asset_id),
            "ResourceNotFoundException",
        )
    )
    return asset_id, asset["revision"]


def _run_settled(ctx, dz, domain_id: str, run_id: str) -> str:
    """Poll the run until it reaches a terminal status, within the check's remaining time."""
    deadline = time.monotonic() + min(300.0, max(ctx.time_left() - 30.0, 10.0))
    while True:
        status = dz.get_metadata_generation_run(domainIdentifier=domain_id, identifier=run_id)[
            "status"
        ]
        if status in _TERMINAL:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"metadata generation run still {status!r} when the wait ran out")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Cancelling a run the domain started is accepted and ends it CANCELED, while cancelling
    a run id the domain never issued is refused as not found and lists nothing.
    """
    dz = ctx.client("datazone")
    domain_id = _domain(ctx, dz)
    project_id = _project(ctx, dz, domain_id)
    asset_id, revision = _table_asset(ctx, dz, domain_id, project_id)

    started = dz.start_metadata_generation_run(
        domainIdentifier=domain_id,
        owningProjectIdentifier=project_id,
        target={"identifier": asset_id, "revision": revision, "type": "ASSET"},
        types=["BUSINESS_DESCRIPTIONS"],
    )
    run_id = started["id"]
    assert _PLAIN_ID.match(run_id), f"StartMetadataGenerationRun returned a {len(run_id)}-char id of unexpected shape"
    ctx.on_cleanup(lambda: _run_settled(ctx, dz, domain_id, run_id))
    assert started["domainId"] == domain_id, "the started run names a different domain"
    assert started["status"] in ("SUBMITTED", "IN_PROGRESS"), (
        f"a just-started run reported {started['status']!r}"
    )

    dz.cancel_metadata_generation_run(domainIdentifier=domain_id, identifier=run_id)
    final = _run_settled(ctx, dz, domain_id, run_id)
    assert final == "CANCELED", f"the cancelled run ended {final!r}, expected 'CANCELED'"

    unknown_id = uuid.uuid4().hex[:20]
    listed = [r["id"] for r in dz.list_metadata_generation_runs(domainIdentifier=domain_id)["items"]]
    assert run_id in listed, f"the started run is missing from the {len(listed)} listed runs"
    assert unknown_id not in listed, "a run id the domain never issued is listed"

    got = _refusal(
        lambda: dz.cancel_metadata_generation_run(domainIdentifier=domain_id, identifier=unknown_id)
    )
    assert got == _MISSING_RUN, f"cancel of an unknown run gave {got!r}"

    got_read = _refusal(
        lambda: dz.get_metadata_generation_run(domainIdentifier=domain_id, identifier=unknown_id)
    )
    assert got_read == _MISSING_RUN, f"get of the unknown run gave {got_read!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
