"""time-series-data-point-get-serves-each-point-and-delete-empties-series."""
from __future__ import annotations

import json
import re
import time
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "time-series-data-point-get-serves-each-point-and-delete-empties-series"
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


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation", "plane:data", "dp:api")
def run(ctx) -> None:
    """Each posted data point is served by its own id with its own timestamp and scores, and
    DeleteTimeSeriesDataPoints for the form empties the series so a point id then reads as not found.

    Reference: https://docs.aws.amazon.com/datazone/latest/APIReference/API_GetTimeSeriesDataPoint.html
    Reference: https://docs.aws.amazon.com/datazone/latest/APIReference/API_DeleteTimeSeriesDataPoints.html
    Reference: https://docs.aws.amazon.com/datazone/latest/userguide/datazone-data-quality.html
    """
    dz = ctx.client("datazone")
    domain_id = _owned_domain(ctx, dz, ctx.client("iam"))
    _, asset_id = _owned_asset(ctx, dz, domain_id)
    form_name = "nightlyquality"
    now = datetime.now(timezone.utc).replace(microsecond=0)
    plan = {"early": (now - timedelta(hours=2), 100.0), "late": (now - timedelta(hours=1), 40.0)}

    minted, sent = {}, {}
    for label, (at, passing) in plan.items():
        form = _quality_form(form_name, passing, at)
        sent[label] = json.loads(form["content"])
        posted = dz.post_time_series_data_points(
            domainIdentifier=domain_id, entityIdentifier=asset_id, entityType="ASSET",
            forms=[form],
        )
        minted[label] = posted["forms"][0]["id"]
        assert re.fullmatch(r"[a-zA-Z0-9_-]{1,36}", minted[label] or ""), (
            f"the {label} post minted a {len(minted[label] or '')}-character id, not 1 to 36 of [a-zA-Z0-9_-]"
        )
    assert minted["early"] != minted["late"], "two posts were given the same data point id"

    # every point is listed once the series converges
    deadline = time.monotonic() + 60
    while sorted(ids := _point_ids(dz, domain_id, asset_id, form_name)) != sorted(minted.values()):
        assert time.monotonic() < deadline, (
            f"the series listed {len(ids)} point(s) 60 s after two posts, expected exactly 2"
        )
        time.sleep(2)

    for label, (at, passing) in plan.items():
        point = dz.get_time_series_data_point(
            domainIdentifier=domain_id, entityIdentifier=asset_id, entityType="ASSET",
            identifier=minted[label], formName=form_name,
        )
        form = point["form"]
        assert form["id"] == minted[label], f"the {label} point read back a different id"
        assert form["formName"] == form_name, f"the {label} point has form name {form['formName']!r}"
        assert form["typeIdentifier"] == QUALITY_FORM_TYPE, (
            f"the {label} point has form type {form['typeIdentifier']!r}"
        )
        assert form["timestamp"] == at, f"the {label} point has timestamp {form['timestamp']!r}, not {at!r}"
        stored = json.loads(form["content"])
        assert stored == sent[label], (
            f"the {label} point serves content {stored!r}, not the {passing!r} result posted"
        )

    dz.delete_time_series_data_points(
        domainIdentifier=domain_id, entityIdentifier=asset_id, entityType="ASSET",
        formName=form_name,
    )
    # once its last point is gone the form itself is unknown to the asset
    no_form = f"The given formName={form_name} not exist under entityId="
    deadline = time.monotonic() + 60
    while True:
        try:
            left = _point_ids(dz, domain_id, asset_id, form_name)
        except ClientError as exc:
            code, message = exc.response["Error"]["Code"], exc.response["Error"].get("Message") or ""
            assert code == "ResourceNotFoundException" and message.startswith(no_form) and message.endswith("."), (
                f"listing the deleted form answered {code} {message!r}, "
                f"expected ResourceNotFoundException {no_form!r}<asset id>'.'"
            )
            assert re.fullmatch(r"[a-zA-Z0-9_-]{1,36}", message[len(no_form):-1]), (
                "the not-found message does not name an asset id between its fixed parts"
            )
            break
        assert time.monotonic() < deadline, (
            f"the form still listed {len(left)} point(s) 60 s after DeleteTimeSeriesDataPoints"
        )
        time.sleep(2)
    # a point read by id converges to not found once its form is deleted
    head = "The given dataPoint="
    tail = f" and formName={form_name}."
    deadline = time.monotonic() + 120
    while True:
        try:
            dz.get_time_series_data_point(
                domainIdentifier=domain_id, entityIdentifier=asset_id, entityType="ASSET",
                identifier=minted["early"], formName=form_name,
            )
        except ClientError as exc:
            code, message = exc.response["Error"]["Code"], exc.response["Error"].get("Message") or ""
            assert code == "ResourceNotFoundException" and message.startswith(head) and message.endswith(tail), (
                f"reading a deleted data point answered {code} {message!r}, "
                f"expected ResourceNotFoundException {head!r}<point> not found with entityId=<asset>{tail!r}"
            )
            assert re.fullmatch(
                r"[a-zA-Z0-9_-]{1,36} not found with entityId=[a-zA-Z0-9_-]{1,36}",
                message[len(head):-len(tail)],
            ), "the not-found message does not name a point id and an asset id between its fixed parts"
            break
        assert time.monotonic() < deadline, (
            "the deleted data point was still served by id 120 s after DeleteTimeSeriesDataPoints"
        )
        time.sleep(2)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
