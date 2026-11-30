"""post-time-series-data-points-unknown-asset-rejected."""
from __future__ import annotations

import json
import re
import time
from datetime import datetime, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "post-time-series-data-points-unknown-asset-rejected"
GROUP = "time-series"
SERVICES = ["datazone"]

QUALITY_FORM_TYPE = "amazon.datazone.DataQualityResultFormType"
UNKNOWN_ASSET_MESSAGE = "Requested asset cannot be found in domain"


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


def _quality_form(form_name, passing):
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
        "timestamp": datetime.now(timezone.utc), "content": json.dumps(content),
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
    """PostTimeSeriesDataPoints for an asset id the domain never held, or one it deleted, is refused
    as not found and records nothing, while the same post on a live asset of the domain is stored.

    Reference: https://docs.aws.amazon.com/datazone/latest/APIReference/API_PostTimeSeriesDataPoints.html
    Reference: https://docs.aws.amazon.com/datazone/latest/userguide/datazone-data-quality.html
    """
    dz = ctx.client("datazone")
    domain_id = _owned_domain(ctx, dz, ctx.client("iam"))
    _, asset_id = _owned_asset(ctx, dz, domain_id)
    form_name = "orderquality"

    # positive control: the live asset accepts the data point
    posted = dz.post_time_series_data_points(
        domainIdentifier=domain_id, entityIdentifier=asset_id, entityType="ASSET",
        forms=[_quality_form(form_name, 100.0)],
    )
    assert posted["entityId"] == asset_id, (
        f"the post answered for entity {posted['entityId']!r}, not the asset it was sent to"
    )
    assert len(posted["forms"]) == 1, f"one form was posted, the answer holds {len(posted['forms'])}"
    point_id = posted["forms"][0]["id"]
    assert re.fullmatch(r"[a-zA-Z0-9_-]{1,36}", point_id or ""), (
        f"the post minted a {len(point_id or '')}-character id, not 1 to 36 of [a-zA-Z0-9_-]"
    )

    # the same request naming an asset id the domain never minted
    never_minted = "a" + asset_id[1:] if asset_id[0] != "a" else "b" + asset_id[1:]
    got = _refusal(lambda: dz.post_time_series_data_points(
        domainIdentifier=domain_id, entityIdentifier=never_minted, entityType="ASSET",
        forms=[_quality_form(form_name, 50.0)],
    ))
    assert got == ("ResourceNotFoundException", UNKNOWN_ASSET_MESSAGE), (
        f"posting to an asset id the domain never held answered {got!r}"
    )
    got = _refusal(lambda: dz.list_time_series_data_points(
        domainIdentifier=domain_id, entityIdentifier=never_minted, entityType="ASSET",
        formName=form_name,
    ))
    assert got == ("ResourceNotFoundException", UNKNOWN_ASSET_MESSAGE), (
        f"listing the never-minted asset's data points answered {got!r}"
    )

    # the refused post left the live asset's series exactly as the control wrote it
    ids = _point_ids(dz, domain_id, asset_id, form_name)
    assert ids == [point_id], f"the live asset's series holds {len(ids)} point(s), expected only 1"
    control = dz.get_time_series_data_point(
        domainIdentifier=domain_id, entityIdentifier=asset_id, entityType="ASSET",
        identifier=point_id, formName=form_name,
    )["form"]
    score = json.loads(control["content"])["passingPercentage"]
    assert control["id"] == point_id and score == 100.0, (
        f"the control point read back by id scores {score!r}, not the 100.0 it was posted with"
    )

    # once the asset is deleted, its id is refused the same way
    dz.delete_asset(domainIdentifier=domain_id, identifier=asset_id)
    got = _refusal(lambda: dz.post_time_series_data_points(
        domainIdentifier=domain_id, entityIdentifier=asset_id, entityType="ASSET",
        forms=[_quality_form(form_name, 75.0)],
    ))
    assert got == ("ResourceNotFoundException", UNKNOWN_ASSET_MESSAGE), (
        f"posting to the deleted asset answered {got!r}"
    )
    # and the refused post recorded nothing under the deleted asset's id
    got = _refusal(lambda: dz.list_time_series_data_points(
        domainIdentifier=domain_id, entityIdentifier=asset_id, entityType="ASSET",
        formName=form_name,
    ))
    assert got == ("ResourceNotFoundException", UNKNOWN_ASSET_MESSAGE), (
        f"listing the deleted asset's data points answered {got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
