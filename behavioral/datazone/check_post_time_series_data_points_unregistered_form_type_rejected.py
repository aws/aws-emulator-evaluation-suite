"""post-time-series-data-points-unregistered-form-type-rejected."""
from __future__ import annotations

import json
import re
import time
from datetime import datetime, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "post-time-series-data-points-unregistered-form-type-rejected"
GROUP = "time-series"
SERVICES = ["datazone"]

QUALITY_FORM_TYPE = "amazon.datazone.DataQualityResultFormType"


def _undo(fn, *gone_codes):
    """A cleanup that runs ``fn`` and raises on anything but the resource's own gone codes."""

    def run_undo() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return run_undo


def _refusal(fn):
    """``(code, message)`` of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    answer.pop("ResponseMetadata", None)
    raise AssertionError(f"the call was expected to be refused but succeeded: {answer!r}")


def _domain_gone(dz, domain_id) -> bool:
    try:
        return dz.get_domain(identifier=domain_id)["status"] == "DELETED"
    except ClientError as exc:
        if exc.response["Error"]["Code"] in ("ResourceNotFoundException", "AccessDeniedException"):
            return True
        raise


def _drop_domain(dz, domain_id):
    """Delete the domain and wait until it is gone, so its execution role outlives it."""
    try:
        dz.delete_domain(identifier=domain_id, skipDeletionCheck=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + 180
    while not _domain_gone(dz, domain_id):
        if time.monotonic() > deadline:
            raise AssertionError("the domain was still present 180 s after DeleteDomain")
        time.sleep(2)


def _owned_domain(ctx, dz, iam):
    """A V1 domain with its own execution role, AVAILABLE, both torn down after the check."""
    role = ctx.unique_name("sim2real-dzts-exec-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "datazone.amazonaws.com"},
            "Action": ["sts:AssumeRole", "sts:TagSession", "sts:SetContext"],
        }],
    }
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_undo(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    # a new role becomes assumable by DataZone only after IAM propagates it
    for attempt in range(10):
        try:
            domain_id = dz.create_domain(
                name=ctx.unique_name("sim2real-dzts-"), domainExecutionRole=role_arn,
                tags={"sim2real": CHECK},
            )["id"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 8))
    ctx.on_cleanup(lambda: _drop_domain(dz, domain_id))
    deadline = time.monotonic() + 300
    while (status := dz.get_domain(identifier=domain_id)["status"]) != "AVAILABLE":
        assert status == "CREATING", f"the domain left CREATING for {status!r}, not AVAILABLE"
        assert time.monotonic() < deadline, "the domain was not AVAILABLE within 300 s"
        time.sleep(2)
    return domain_id


def _owned_asset(ctx, dz, domain_id):
    """A project, a custom asset type and one asset of it; returns ``(project_id, asset_id)``."""
    # the domain assumes its execution role for a project only once IAM has propagated it
    for attempt in range(10):
        try:
            project_id = dz.create_project(
                domainIdentifier=domain_id, name=ctx.unique_name("sim2real-dzts-proj-"),
            )["id"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 8))
    ctx.on_cleanup(_undo(lambda: dz.delete_project(
        domainIdentifier=domain_id, identifier=project_id, skipDeletionCheck=True,
    ), "ResourceNotFoundException"))
    type_name = dz.create_asset_type(
        domainIdentifier=domain_id, name=ctx.unique_name("Sim2realQualityTarget"),
        formsInput={}, owningProjectIdentifier=project_id,
    )["name"]
    ctx.on_cleanup(_undo(lambda: dz.delete_asset_type(
        domainIdentifier=domain_id, identifier=type_name,
    ), "ResourceNotFoundException"))
    asset_id = dz.create_asset(
        domainIdentifier=domain_id, name=ctx.unique_name("sim2real-dzts-asset-"),
        typeIdentifier=type_name, owningProjectIdentifier=project_id,
    )["id"]
    ctx.on_cleanup(_undo(lambda: dz.delete_asset(
        domainIdentifier=domain_id, identifier=asset_id,
    ), "ResourceNotFoundException"))
    return project_id, asset_id


def _quality_form(form_name, passing, at=None):
    content = {
        "evaluations": [{
            "types": ["Completeness"], "description": "Completeness \"order_id\" >= 0.9",
            "details": {}, "applicableFields": ["order_id"], "status": "PASS",
        }],
        "passingPercentage": passing,
        "evaluationsCount": 1,
    }
    return {
        "formName": form_name, "typeIdentifier": QUALITY_FORM_TYPE,
        "timestamp": at or datetime.now(timezone.utc), "content": json.dumps(content),
    }


def _point_ids(dz, domain_id, asset_id, form_name):
    ids, token = [], None
    while True:
        kw = {"nextToken": token} if token else {}
        page = dz.list_time_series_data_points(
            domainIdentifier=domain_id, entityIdentifier=asset_id, entityType="ASSET",
            formName=form_name, **kw,
        )
        ids += [item["id"] for item in page["items"]]
        token = page.get("nextToken")
        if not token:
            return ids


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """A data point whose typeIdentifier names a form type the domain never registered is refused
    and stores nothing, while the same point typed with the data quality form type is stored.

    Reference: https://docs.aws.amazon.com/datazone/latest/APIReference/API_PostTimeSeriesDataPoints.html
    Reference: https://docs.aws.amazon.com/datazone/latest/userguide/datazone-data-quality.html
    """
    dz = ctx.client("datazone")
    domain_id = _owned_domain(ctx, dz, ctx.client("iam"))
    _, asset_id = _owned_asset(ctx, dz, domain_id)
    form_name = "typedquality"
    unregistered = "Sim2realNeverRegisteredForm"

    form = dict(_quality_form(form_name, 80.0), typeIdentifier=unregistered)
    got = _refusal(lambda: dz.post_time_series_data_points(
        domainIdentifier=domain_id, entityIdentifier=asset_id, entityType="ASSET", forms=[form],
    ))
    # the message names the type qualified by its owning domain
    code, message = got[0], got[1] or ""
    head = "Type Form#"
    tail = f"#{unregistered} is not registered"
    assert code == "ValidationException" and message.startswith(head) and message.endswith(tail), (
        f"posting an unregistered form type answered {got!r}, "
        f"expected ValidationException {head!r}<domain>{tail!r}"
    )
    # the owning domain is spelled with an underscore after its dzd prefix
    assert re.fullmatch(r"dzd_[a-zA-Z0-9_-]{1,36}", message[len(head):-len(tail)]), (
        "the refusal does not qualify the type by a dzd_ domain id"
    )

    got = _refusal(lambda: dz.list_time_series_data_points(
        domainIdentifier=domain_id, entityIdentifier=asset_id, entityType="ASSET",
        formName=form_name,
    ))
    lead = f"The given formName={form_name} not exist under entityId="
    code, message = got[0], got[1] or ""
    assert code == "ResourceNotFoundException" and message.startswith(lead) and message.endswith("."), (
        f"after the unregistered form type was refused, listing the form answered {got!r}, "
        f"expected ResourceNotFoundException {lead!r}<asset id>'.'"
    )
    assert re.fullmatch(r"[a-zA-Z0-9_-]{1,36}", message[len(lead):-1]), (
        "the not-found message does not name an asset id between its fixed parts"
    )

    posted = dz.post_time_series_data_points(
        domainIdentifier=domain_id, entityIdentifier=asset_id, entityType="ASSET",
        forms=[_quality_form(form_name, 80.0)],
    )
    assert posted["forms"][0]["typeIdentifier"] == QUALITY_FORM_TYPE, (
        f"the stored point carries type {posted['forms'][0]['typeIdentifier']!r}"
    )
    point_id = posted["forms"][0]["id"]
    assert re.fullmatch(r"[a-zA-Z0-9_-]{1,36}", point_id or ""), (
        f"the post minted a {len(point_id or '')}-character id, not 1 to 36 of [a-zA-Z0-9_-]"
    )
    deadline = time.monotonic() + 60
    while (ids := _point_ids(dz, domain_id, asset_id, form_name)) != [point_id]:
        assert time.monotonic() < deadline, (
            f"the asset listed {len(ids)} point(s) 60 s after the typed post, expected exactly 1"
        )
        time.sleep(2)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
