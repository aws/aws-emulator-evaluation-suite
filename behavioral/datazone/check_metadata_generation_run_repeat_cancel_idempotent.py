"""metadata-generation-run-repeat-cancel-idempotent."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "metadata-generation-run-repeat-cancel-idempotent"
GROUP = "metadata-generation"
SERVICES = ["datazone"]

_EXEC_POLICY = "AmazonDataZoneDomainExecutionRolePolicy"
_FINISHED = {"CANCELED", "SUCCEEDED", "FAILED", "PARTIALLY_SUCCEEDED"}
_RUN_ID = re.compile(r"[a-zA-Z0-9_-]{1,36}")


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
    name = ctx.unique_name("sim2real-dzmi-role-")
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
    name = ctx.unique_name("sim2real-dzmi-")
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
    ctx.on_cleanup(_teardown(lambda: dz.delete_asset(domainIdentifier=domain_id, identifier=asset_id),
                             "ResourceNotFoundException"))
    return asset_id


def _budget_s(ctx, cap_s: float, reserve_s: float) -> float:
    """A wait's timeout: ``cap_s``, cut to the time left less ``reserve_s`` but not below half."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, max(left - reserve_s, left / 2)))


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


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Cancelling a metadata generation run is idempotent: a repeat cancel of the CANCELED run is
    accepted, the run and its asset-scoped listing still report it CANCELED, and a sibling run keeps
    its types and target and is not CANCELED.
    """
    iam = ctx.client("iam")
    dz = ctx.client("datazone")
    role_arn = _execution_role(ctx, iam)
    domain_id = _new_domain(ctx, dz, role_arn)
    project_id = _new_project(ctx, dz, domain_id, "sim2real-dzmi-proj-")
    ctx.on_cleanup(_teardown(lambda: dz.delete_project(domainIdentifier=domain_id, identifier=project_id),
                             "ResourceNotFoundException"))
    asset_id = _glue_table_asset(ctx, dz, domain_id, project_id)

    def start(kinds):
        run_id = dz.start_metadata_generation_run(
            domainIdentifier=domain_id, owningProjectIdentifier=project_id,
            target={"identifier": asset_id, "type": "ASSET"}, types=kinds)["id"]
        assert _RUN_ID.fullmatch(run_id), f"run id of {len(run_id)} chars is outside the model pattern"
        ctx.on_cleanup(_teardown(lambda: _cancel_and_settle(dz, domain_id, run_id),
                                 "ResourceNotFoundException"))
        return run_id

    target_run = start(["BUSINESS_NAMES"])
    sibling_run = start(["BUSINESS_DESCRIPTIONS"])
    dz.cancel_metadata_generation_run(domainIdentifier=domain_id, identifier=target_run)
    final = _cancel_and_settle(dz, domain_id, target_run)
    assert final == "CANCELED", f"run settled as {final!r} after its cancel, expected 'CANCELED'"

    def sibling_view():
        got = dz.get_metadata_generation_run(domainIdentifier=domain_id, identifier=sibling_run)
        return got["status"], got["types"], got["target"]["identifier"], got["target"]["type"]

    sibling_before = sibling_view()
    assert sibling_before[1:] == (["BUSINESS_DESCRIPTIONS"], asset_id, "ASSET"), (
        f"the sibling run read back as {sibling_before[1]!r} on a {sibling_before[3]!r} target"
    )
    assert sibling_before[0] != "CANCELED", "the sibling run reads CANCELED though only its peer was"

    repeat = dz.cancel_metadata_generation_run(domainIdentifier=domain_id, identifier=target_run)
    assert repeat["ResponseMetadata"]["HTTPStatusCode"] == 200, (
        f"repeat cancel answered HTTP {repeat['ResponseMetadata']['HTTPStatusCode']}"
    )
    after = dz.get_metadata_generation_run(domainIdentifier=domain_id, identifier=target_run)
    assert after["status"] == "CANCELED", f"run reads {after['status']!r} after the repeat cancel"
    assert after["types"] == ["BUSINESS_NAMES"], f"run types changed to {after['types']!r}"
    cap_s = 60.0
    timeout_s = _budget_s(ctx, cap_s, 120.0)
    deadline = time.monotonic() + timeout_s
    while True:
        pages = dz.get_paginator("list_metadata_generation_runs").paginate(
            domainIdentifier=domain_id, targetIdentifier=asset_id, status="CANCELED")
        canceled = {r["id"] for page in pages for r in page["items"]}
        if target_run in canceled:
            break
        if time.monotonic() >= deadline:
            if timeout_s < cap_s:
                raise TimeoutError(
                    "the CANCELED listing for the asset never held the cancelled run: the run "
                    "budget ended first; not graded"
                )
            raise AssertionError(
                f"CANCELED listing for the asset held {len(canceled)} runs, none the cancelled run"
            )
        time.sleep(2)
    # The sibling may finish on its own, but nothing here cancels it.
    assert sibling_run not in canceled, "cancelling one run also cancelled its sibling run"
    sibling_after = sibling_view()
    assert sibling_after[1:] == sibling_before[1:], (
        f"the repeat cancel changed the sibling run's types to {sibling_after[1]!r}"
    )
    assert sibling_after[0] != "CANCELED", "the sibling run reads CANCELED after its peer's repeat cancel"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
