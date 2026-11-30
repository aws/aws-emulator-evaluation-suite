"""time-series-data-points-window-and-delete."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "time-series-data-points-window-and-delete"
GROUP = "time-series"
SERVICES = ["datazone"]

_EXEC_POLICY = "AmazonDataZoneDomainExecutionRolePolicy"
_FORM = "nightly_quality"
_QUALITY_TYPE = "amazon.datazone.DataQualityResultFormType"
_ASSET_ID = re.compile(r"[a-zA-Z0-9_-]{1,36}")
_POINT_ID = re.compile(r"[a-zA-Z0-9_-]{0,36}")


def _exec_policy_document(ctx) -> str:
    """The statements of the AWS-managed AmazonDataZoneDomainExecutionRolePolicy policy, as an inline policy."""
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "DomainExecutionRoleStatement",
                "Effect": "Allow",
                "Action": [
                    "datazone:AcceptPredictions",
                    "datazone:AcceptSubscriptionRequest",
                    "datazone:AddEntityOwner",
                    "datazone:AddPolicyGrant",
                    "datazone:CancelMetadataGenerationRun",
                    "datazone:CancelSubscription",
                    "datazone:CreateAsset",
                    "datazone:CreateAssetFilter",
                    "datazone:CreateAssetRevision",
                    "datazone:CreateAssetType",
                    "datazone:CreateDataProduct",
                    "datazone:CreateDataProductRevision",
                    "datazone:CreateDataSource",
                    "datazone:CreateDomainUnit",
                    "datazone:CreateEnvironment",
                    "datazone:CreateEnvironmentBlueprint",
                    "datazone:CreateEnvironmentProfile",
                    "datazone:CreateFormType",
                    "datazone:CreateGlossary",
                    "datazone:CreateGlossaryTerm",
                    "datazone:CreateListingChangeSet",
                    "datazone:CreateProject",
                    "datazone:CreateProjectMembership",
                    "datazone:CreateRule",
                    "datazone:CreateSubscriptionGrant",
                    "datazone:CreateSubscriptionRequest",
                    "datazone:DeleteAsset",
                    "datazone:DeleteAssetFilter",
                    "datazone:DeleteAssetType",
                    "datazone:DeleteDataProduct",
                    "datazone:DeleteDataSource",
                    "datazone:DeleteDomainUnit",
                    "datazone:DeleteEnvironment",
                    "datazone:DeleteEnvironmentBlueprint",
                    "datazone:DeleteEnvironmentProfile",
                    "datazone:DeleteFormType",
                    "datazone:DeleteGlossary",
                    "datazone:DeleteGlossaryTerm",
                    "datazone:DeleteListing",
                    "datazone:DeleteProject",
                    "datazone:DeleteProjectMembership",
                    "datazone:DeleteRule",
                    "datazone:DeleteSubscriptionGrant",
                    "datazone:DeleteSubscriptionRequest",
                    "datazone:DeleteSubscriptionTarget",
                    "datazone:DeleteTimeSeriesDataPoints",
                    "datazone:GetAsset",
                    "datazone:GetAssetFilter",
                    "datazone:GetAssetType",
                    "datazone:GetDataProduct",
                    "datazone:GetDataSource",
                    "datazone:GetDataSourceRun",
                    "datazone:GetDomain",
                    "datazone:GetDomainUnit",
                    "datazone:GetEnvironment",
                    "datazone:GetEnvironmentAction",
                    "datazone:GetEnvironmentActionLink",
                    "datazone:GetEnvironmentBlueprint",
                    "datazone:GetEnvironmentBlueprintConfiguration",
                    "datazone:GetEnvironmentCredentials",
                    "datazone:GetEnvironmentProfile",
                    "datazone:GetFormType",
                    "datazone:GetGlossary",
                    "datazone:GetGlossaryTerm",
                    "datazone:GetGroupProfile",
                    "datazone:GetLineageNode",
                    "datazone:GetListing",
                    "datazone:GetMetadataGenerationRun",
                    "datazone:GetProject",
                    "datazone:GetRule",
                    "datazone:GetSubscription",
                    "datazone:GetSubscriptionEligibility",
                    "datazone:GetSubscriptionGrant",
                    "datazone:GetSubscriptionRequestDetails",
                    "datazone:GetSubscriptionTarget",
                    "datazone:GetTimeSeriesDataPoint",
                    "datazone:GetUserProfile",
                    "datazone:ListAccountEnvironments",
                    "datazone:ListAssetFilters",
                    "datazone:ListAssetRevisions",
                    "datazone:ListDataProductRevisions",
                    "datazone:ListDataSourceRunActivities",
                    "datazone:ListDataSourceRuns",
                    "datazone:ListDataSources",
                    "datazone:ListDomainUnitsForParent",
                    "datazone:ListEntityOwners",
                    "datazone:ListEnvironmentActions",
                    "datazone:ListEnvironmentBlueprintConfigurationSummaries",
                    "datazone:ListEnvironmentBlueprintConfigurations",
                    "datazone:ListEnvironmentBlueprints",
                    "datazone:ListEnvironmentProfiles",
                    "datazone:ListEnvironments",
                    "datazone:ListGroupsForUser",
                    "datazone:ListLineageNodeHistory",
                    "datazone:ListMetadataGenerationRuns",
                    "datazone:ListNotifications",
                    "datazone:ListPolicyGrants",
                    "datazone:ListProjectMemberships",
                    "datazone:ListProjects",
                    "datazone:ListRules",
                    "datazone:ListSubscriptionGrants",
                    "datazone:ListSubscriptionRequests",
                    "datazone:ListSubscriptionTargets",
                    "datazone:ListSubscriptions",
                    "datazone:ListTimeSeriesDataPoints",
                    "datazone:ListWarehouseMetadata",
                    "datazone:QueryGraph",
                    "datazone:RejectPredictions",
                    "datazone:RejectSubscriptionRequest",
                    "datazone:RemoveEntityOwner",
                    "datazone:RemovePolicyGrant",
                    "datazone:RevokeSubscription",
                    "datazone:Search",
                    "datazone:SearchGroupProfiles",
                    "datazone:SearchListings",
                    "datazone:SearchRules",
                    "datazone:SearchTypes",
                    "datazone:SearchUserProfiles",
                    "datazone:StartDataSourceRun",
                    "datazone:StartMetadataGenerationRun",
                    "datazone:UpdateAssetFilter",
                    "datazone:UpdateDataSource",
                    "datazone:UpdateDomainUnit",
                    "datazone:UpdateEnvironment",
                    "datazone:UpdateEnvironmentBlueprint",
                    "datazone:UpdateEnvironmentDeploymentStatus",
                    "datazone:UpdateEnvironmentProfile",
                    "datazone:UpdateGlossary",
                    "datazone:UpdateGlossaryTerm",
                    "datazone:UpdateProject",
                    "datazone:UpdateRule",
                    "datazone:UpdateSubscriptionGrantStatus",
                    "datazone:UpdateSubscriptionRequest"
                ],
                "Resource": "*"
            },
            {
                "Sid": "RAMResourceShareStatement",
                "Effect": "Allow",
                "Action": "ram:GetResourceShareAssociations",
                "Resource": "*"
            }
        ]
    })


def _teardown(undo, *not_found):
    """Run ``undo``; only the named not-found codes count as already gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _budget_s(ctx, cap_s: float, reserve_s: float) -> float:
    """A wait's timeout: ``cap_s``, cut to the time left less ``reserve_s`` but not below half."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, max(left - reserve_s, left / 2)))


def _refused_within(fn, budget_s):
    """(code, message) once ``fn`` is refused; a delete settles eventually, so success is re-read."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            result = fn()
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
        if time.monotonic() >= deadline:
            raise AssertionError(f"still answered {result!r} {budget_s:.0f} s after the delete")
        time.sleep(2)


def _execution_role(ctx, iam):
    name = ctx.unique_name("sim2real-dzts-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "datazone.amazonaws.com"},
            "Action": ["sts:AssumeRole", "sts:TagSession", "sts:SetContext"],
        }],
    }
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName=_EXEC_POLICY,
                        PolicyDocument=_exec_policy_document(ctx))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName=_EXEC_POLICY),
                             "NoSuchEntity"))
    return arn


def _domain_ids(dz):
    return {d["id"] for page in dz.get_paginator("list_domains").paginate() for d in page["items"]}


def _remove_domain(dz, domain_id):
    """Delete the domain with everything in it and wait until it is no longer listed."""
    dz.delete_domain(identifier=domain_id, skipDeletionCheck=True)
    for _ in range(150):
        if domain_id not in _domain_ids(dz):
            return
        time.sleep(2)
    raise AssertionError(f"domain {domain_id!r} was still listed 300 s after its delete")


def _new_domain(ctx, dz, role_arn):
    """An AVAILABLE domain; the create is retried while the new role propagates."""
    name = ctx.unique_name("sim2real-dzts-")
    for attempt in range(10):
        try:
            created = dz.create_domain(name=name, domainExecutionRole=role_arn,
                                       tags={"sim2real": CHECK})
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in ("ValidationException", "AccessDeniedException"):
                raise
            if attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    domain_id = created["id"]
    ctx.on_cleanup(lambda: _remove_domain(dz, domain_id))
    deadline = time.monotonic() + max(30.0, min(300.0, ctx.time_left() - 120.0))
    status = dz.get_domain(identifier=domain_id)["status"]
    while status == "CREATING" and time.monotonic() < deadline:
        time.sleep(2)
        status = dz.get_domain(identifier=domain_id)["status"]
    assert status == "AVAILABLE", f"domain settled in status {status!r}, expected 'AVAILABLE'"
    return domain_id


def _new_project(ctx, dz, domain_id, prefix):
    """A project in the domain; the create is retried while the domain's new role propagates."""
    name = ctx.unique_name(prefix)
    for attempt in range(8):
        try:
            return dz.create_project(domainIdentifier=domain_id, name=name)["id"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 10))


def _glue_table_asset(ctx, dz, domain_id, project_id):
    columns = [{"columnName": "shipment_id", "dataType": "bigint"},
               {"columnName": "carrier", "dataType": "string"},
               {"columnName": "weight_kg", "dataType": "double"}]
    form = {"catalogId": ctx.account, "region": ctx.region, "databaseName": "logistics",
            "tableName": "shipments",
            "tableArn": f"arn:aws:glue:{ctx.region}:{ctx.account}:table/logistics/shipments",
            "columns": columns}
    asset = dz.create_asset(
        domainIdentifier=domain_id, owningProjectIdentifier=project_id, name="shipments",
        typeIdentifier="amazon.datazone.GlueTableAssetType",
        formsInput=[{"formName": "GlueTableForm", "typeIdentifier": "amazon.datazone.GlueTableFormType",
                     "content": json.dumps(form)}],
    )
    asset_id = asset["id"]
    assert _ASSET_ID.fullmatch(asset_id), f"asset id has shape {len(asset_id)} chars outside the model pattern"
    ctx.on_cleanup(_teardown(lambda: dz.delete_asset(domainIdentifier=domain_id, identifier=asset_id),
                             "ResourceNotFoundException"))
    return asset_id


def _points(dz, domain_id, asset_id, **window):
    pages = dz.get_paginator("list_time_series_data_points").paginate(
        domainIdentifier=domain_id, entityIdentifier=asset_id, entityType="ASSET", formName=_FORM,
        **window)
    return {p["id"]: p for page in pages for p in page["items"]}


def _latest_form_names(dz, domain_id, asset_id):
    """Form names the asset itself reports among its latest time series data point forms."""
    asset = dz.get_asset(domainIdentifier=domain_id, identifier=asset_id)
    return {f["formName"] for f in asset.get("latestTimeSeriesDataPointFormsOutput", [])}


def _form_dropped_from_asset(dz, domain_id, asset_id, budget_s):
    """Re-read the asset until it no longer reports the form; a delete settles eventually."""
    deadline = time.monotonic() + budget_s
    names = _latest_form_names(dz, domain_id, asset_id)
    while _FORM in names and time.monotonic() < deadline:
        time.sleep(2)
        names = _latest_form_names(dz, domain_id, asset_id)
    return names


@tags("axis:happy-path", "cap:c1", "concern:representation", "concern:negative-classes",
      "plane:control")
def run(ctx) -> None:
    """Time series data points posted to an asset form read back by id and by time window; deleting
    the form's points leaves the form unknown to the asset, to its listing and to a read by id.
    """
    iam = ctx.client("iam")
    dz = ctx.client("datazone")
    role_arn = _execution_role(ctx, iam)
    domain_id = _new_domain(ctx, dz, role_arn)
    project_id = _new_project(ctx, dz, domain_id, "sim2real-dzts-proj-")
    ctx.on_cleanup(_teardown(lambda: dz.delete_project(domainIdentifier=domain_id, identifier=project_id),
                             "ResourceNotFoundException"))
    asset_id = _glue_table_asset(ctx, dz, domain_id, project_id)

    now = int(time.time())
    older, newer = now - 7200, now - 600
    contents = {older: {"passingPercentage": 62.5, "evaluationsCount": 8},
                newer: {"passingPercentage": 100.0, "evaluationsCount": 8}}
    posted = {}
    for stamp, content in contents.items():
        resp = dz.post_time_series_data_points(
            domainIdentifier=domain_id, entityIdentifier=asset_id, entityType="ASSET",
            forms=[{"formName": _FORM, "typeIdentifier": _QUALITY_TYPE, "timestamp": stamp,
                    "content": json.dumps(content)}])
        assert resp["entityId"] == asset_id, f"post answered entity {resp['entityId']!r}"
        assert len(resp["forms"]) == 1, f"post echoed {len(resp['forms'])} forms, expected 1"
        point_id = resp["forms"][0]["id"]
        assert point_id and _POINT_ID.fullmatch(point_id), (
            f"point id of {len(point_id)} chars is outside the model pattern"
        )
        posted[stamp] = point_id
    assert len(set(posted.values())) == 2, f"posts returned point ids {posted!r}, expected two"

    one = dz.get_time_series_data_point(
        domainIdentifier=domain_id, entityIdentifier=asset_id, entityType="ASSET",
        identifier=posted[older], formName=_FORM)["form"]
    assert json.loads(one["content"]) == contents[older], (
        f"point read back with content {one['content']!r}, expected {contents[older]!r}"
    )
    assert int(one["timestamp"].timestamp()) == older, (
        f"point read back stamped {one['timestamp']!r}, expected epoch {older}"
    )
    assert one["typeIdentifier"] == _QUALITY_TYPE, f"point type was {one['typeIdentifier']!r}"

    cap_s = 90.0
    timeout_s = _budget_s(ctx, cap_s, 120.0)
    deadline = time.monotonic() + timeout_s
    while True:
        everything = set(_points(dz, domain_id, asset_id))
        recent = set(_points(dz, domain_id, asset_id, startedAt=now - 3600, endedAt=now))
        latest = _latest_form_names(dz, domain_id, asset_id)
        if everything == set(posted.values()) and recent == {posted[newer]} and _FORM in latest:
            break
        if time.monotonic() >= deadline:
            if timeout_s < cap_s:
                raise TimeoutError(
                    "after the posts the form listings did not settle: the run budget ended "
                    "first; not graded"
                )
            raise AssertionError(
                f"after the posts the form listing held {len(everything)} points, the last-hour "
                f"window {len(recent)} and the asset's latest forms {sorted(latest)!r}; expected "
                f"both points, only the newer one and {_FORM!r}"
            )
        time.sleep(2)

    dz.delete_time_series_data_points(
        domainIdentifier=domain_id, entityIdentifier=asset_id, entityType="ASSET", formName=_FORM)
    code, message = _refused_within(lambda: _points(dz, domain_id, asset_id), 90.0)
    stable = message.replace(asset_id, "<asset>")
    assert (code, stable) == (
        "ResourceNotFoundException", f"The given formName={_FORM} not exist under entityId=<asset>."
    ), f"listing the deleted form answered {code!r}: {stable!r}"
    code, message = _refused_within(lambda: dz.get_time_series_data_point(
        domainIdentifier=domain_id, entityIdentifier=asset_id, entityType="ASSET",
        identifier=posted[older], formName=_FORM), 90.0)
    stable = message.replace(posted[older], "<point>").replace(asset_id, "<asset>")
    assert (code, stable) == (
        "ResourceNotFoundException",
        f"The given dataPoint=<point> not found with entityId=<asset> and formName={_FORM}.",
    ), f"deleted point read answered {code!r}: {stable!r}"
    remaining = _form_dropped_from_asset(dz, domain_id, asset_id, 90.0)
    assert _FORM not in remaining, (
        f"the asset still reported the deleted form among {sorted(remaining)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
