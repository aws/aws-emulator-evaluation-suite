"""metadata-generation-run-unsupported-asset-type-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "metadata-generation-run-unsupported-asset-type-rejected"
GROUP = "metadata-generation"
SERVICES = ["datazone"]

# The model pattern shared by asset and metadata generation run ids.
_ID = re.compile(r"[a-zA-Z0-9_-]{1,36}")

_EXEC_POLICY = "AmazonDataZoneDomainExecutionRolePolicy"
_FINISHED = {"CANCELED", "SUCCEEDED", "FAILED", "PARTIALLY_SUCCEEDED"}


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


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _execution_role(ctx, iam):
    name = ctx.unique_name("sim2real-dzmu-role-")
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
    name = ctx.unique_name("sim2real-dzmu-")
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
    assert _ID.fullmatch(asset_id), f"table asset id of {len(asset_id)} chars is outside the model pattern"
    ctx.on_cleanup(_teardown(lambda: dz.delete_asset(domainIdentifier=domain_id, identifier=asset_id),
                             "ResourceNotFoundException"))
    return asset_id


def _cancel_and_settle(dz, domain_id, run_id):
    """Cancel a run unless it already finished, then wait for a finished status."""
    status = dz.get_metadata_generation_run(domainIdentifier=domain_id, identifier=run_id)["status"]
    if status not in _FINISHED:
        dz.cancel_metadata_generation_run(domainIdentifier=domain_id, identifier=run_id)
    deadline = time.monotonic() + 120.0
    while status not in _FINISHED:
        if time.monotonic() >= deadline:
            raise AssertionError(f"run {run_id!r} still {status!r} 120 s after its cancel")
        time.sleep(2)
        status = dz.get_metadata_generation_run(domainIdentifier=domain_id, identifier=run_id)["status"]
    return status


def _plain_asset(ctx, dz, domain_id, project_id):
    """An asset of a project-defined type that carries no schema form."""
    type_name = ctx.unique_name("sim2real_dzmu_type_").replace("-", "_")
    dz.create_asset_type(domainIdentifier=domain_id, owningProjectIdentifier=project_id,
                         name=type_name, formsInput={})
    ctx.on_cleanup(_teardown(lambda: dz.delete_asset_type(domainIdentifier=domain_id,
                                                          identifier=type_name),
                             "ResourceNotFoundException"))
    asset_id = dz.create_asset(domainIdentifier=domain_id, owningProjectIdentifier=project_id,
                               name="field-notes", typeIdentifier=type_name)["id"]
    assert _ID.fullmatch(asset_id), f"plain asset id of {len(asset_id)} chars is outside the model pattern"
    ctx.on_cleanup(_teardown(lambda: dz.delete_asset(domainIdentifier=domain_id, identifier=asset_id),
                             "ResourceNotFoundException"))
    return asset_id


def _run_targets(dz, domain_id):
    pages = dz.get_paginator("list_metadata_generation_runs").paginate(domainIdentifier=domain_id)
    return {r["id"]: r["target"]["identifier"] for page in pages for r in page["items"]}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Description generation for an asset whose type has no table schema is refused as unsupported
    and starts no run, while the same request for a Glue table asset in the project starts one.
    """
    iam = ctx.client("iam")
    dz = ctx.client("datazone")
    role_arn = _execution_role(ctx, iam)
    domain_id = _new_domain(ctx, dz, role_arn)
    project_id = _new_project(ctx, dz, domain_id, "sim2real-dzmu-proj-")
    ctx.on_cleanup(_teardown(lambda: dz.delete_project(domainIdentifier=domain_id, identifier=project_id),
                             "ResourceNotFoundException"))
    table_id = _glue_table_asset(ctx, dz, domain_id, project_id)
    plain_id = _plain_asset(ctx, dz, domain_id, project_id)

    code, message = _refusal(lambda: dz.start_metadata_generation_run(
        domainIdentifier=domain_id, owningProjectIdentifier=project_id,
        target={"identifier": plain_id, "type": "ASSET"}, types=["BUSINESS_DESCRIPTIONS"]))
    assert code == "ValidationException", f"unsupported asset type answered {code!r}: {message!r}"
    expected = "Metadata Descriptions Generation is not supported for input asset type"
    assert message == expected, f"unsupported asset type message was {message!r}, expected {expected!r}"
    assert _run_targets(dz, domain_id) == {}, (
        f"the refused request left runs behind: {_run_targets(dz, domain_id)!r}"
    )

    started = dz.start_metadata_generation_run(
        domainIdentifier=domain_id, owningProjectIdentifier=project_id,
        target={"identifier": table_id, "type": "ASSET"}, types=["BUSINESS_DESCRIPTIONS"])
    run_id = started["id"]
    assert _ID.fullmatch(run_id), f"run id of {len(run_id)} chars is outside the model pattern"
    ctx.on_cleanup(_teardown(lambda: _cancel_and_settle(dz, domain_id, run_id),
                             "ResourceNotFoundException"))
    assert started["owningProjectId"] == project_id, (
        f"run owned by project {started['owningProjectId']!r}, expected the table asset's project"
    )
    assert started["types"] == ["BUSINESS_DESCRIPTIONS"], f"run types were {started['types']!r}"
    detail = dz.get_metadata_generation_run(domainIdentifier=domain_id, identifier=run_id)
    assert (detail["target"]["identifier"], detail["target"]["type"]) == (table_id, "ASSET"), (
        f"run read back with target {detail['target']!r}, expected the Glue table asset"
    )
    targets = _run_targets(dz, domain_id)
    assert targets == {run_id: table_id}, (
        f"domain runs were {targets!r}, expected only the Glue table asset's run"
    )
    _cancel_and_settle(dz, domain_id, run_id)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
