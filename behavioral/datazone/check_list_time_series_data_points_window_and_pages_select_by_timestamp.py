"""list-time-series-data-points-window-and-pages-select-by-timestamp."""
from __future__ import annotations

import json
import re
import time
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-time-series-data-points-window-and-pages-select-by-timestamp"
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


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """ListTimeSeriesDataPoints bounded by startedAt and endedAt returns only the points whose
    timestamps fall inside the window, each bound excluding points on its own, and paging one
    point at a time yields every point once.

    Reference: https://docs.aws.amazon.com/datazone/latest/APIReference/API_ListTimeSeriesDataPoints.html
    Reference: https://docs.aws.amazon.com/datazone/latest/userguide/datazone-data-quality.html
    """
    dz = ctx.client("datazone")
    domain_id = _owned_domain(ctx, dz, ctx.client("iam"))
    _, asset_id = _owned_asset(ctx, dz, domain_id)
    form_name = "hourlyquality"
    now = datetime.now(timezone.utc).replace(microsecond=0)
    hours_back = {3: 90.0, 2: 60.0, 1: 30.0}

    by_hour = {}
    for back, passing in hours_back.items():
        posted = dz.post_time_series_data_points(
            domainIdentifier=domain_id, entityIdentifier=asset_id, entityType="ASSET",
            forms=[_quality_form(form_name, passing, now - timedelta(hours=back))],
        )
        by_hour[back] = posted["forms"][0]["id"]
        assert re.fullmatch(r"[a-zA-Z0-9_-]{1,36}", by_hour[back] or ""), (
            f"the post {back} h back minted a {len(by_hour[back] or '')}-character id, "
            "not 1 to 36 of [a-zA-Z0-9_-]"
        )

    deadline = time.monotonic() + 60
    while sorted(ids := _point_ids(dz, domain_id, asset_id, form_name)) != sorted(by_hour.values()):
        assert time.monotonic() < deadline, (
            f"the series listed {len(ids)} point(s) 60 s after three posts, expected exactly 3"
        )
        time.sleep(2)

    # each window selects one point; the outer two exclude by one bound alone, so a target
    # that ignored that bound would return all three
    windows = {
        "both bounds around the middle point": (150, 90, 2, 60.0),
        "startedAt alone after the two older points": (90, 30, 1, 30.0),
        "endedAt alone before the two newer points": (240, 150, 3, 90.0),
    }
    for what, (start_back, end_back, back, passing) in windows.items():
        window = dz.list_time_series_data_points(
            domainIdentifier=domain_id, entityIdentifier=asset_id, entityType="ASSET",
            formName=form_name, startedAt=now - timedelta(minutes=start_back),
            endedAt=now - timedelta(minutes=end_back),
        )
        inside = [item["id"] for item in window["items"]]
        assert inside == [by_hour[back]], (
            f"the window bounded by {what} held {len(inside)} point(s); "
            f"expected only the one posted {back} h back"
        )
        summary = json.loads(window["items"][0]["contentSummary"])
        assert summary["passingPercentage"] == passing, (
            f"the window bounded by {what} summarises {summary!r}, not the {passing} score"
        )

    # one point per page: every page holds a point, every page but the last hands on a token
    seen, token = [], None
    for _ in range(len(by_hour) + 2):
        kw = {"nextToken": token} if token else {}
        page = dz.list_time_series_data_points(
            domainIdentifier=domain_id, entityIdentifier=asset_id, entityType="ASSET",
            formName=form_name, maxResults=1, **kw,
        )
        assert len(page["items"]) == 1, (
            f"page {len(seen) + 1} of a maxResults=1 listing held {len(page['items'])} points"
        )
        seen += [item["id"] for item in page["items"]]
        token = page.get("nextToken")
        if len(seen) < len(by_hour):
            assert token, f"page {len(seen)} of {len(by_hour)} points carried no nextToken"
        if not token:
            break
    else:
        raise AssertionError(
            f"paging one at a time still handed on a nextToken after {len(seen)} pages"
        )
    assert sorted(seen) == sorted(by_hour.values()), (
        f"paging one at a time returned {len(seen)} id(s), {len(set(seen))} distinct; expected the 3 posted"
    )

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
