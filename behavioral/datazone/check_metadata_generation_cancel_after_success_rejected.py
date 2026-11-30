"""metadata-generation-cancel-after-success-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "metadata-generation-cancel-after-success-rejected"
GROUP = "overly-permissive"
SERVICES = ["datazone"]

_ROLE_POLICY = "AmazonDataZoneDomainExecutionRolePolicy"
_TERMINAL = ("SUCCEEDED", "CANCELED", "FAILED", "PARTIALLY_SUCCEEDED")


_DOMAIN_ID = r"dzd[-_][a-zA-Z0-9_-]{1,36}"
_RESOURCE_ID = r"[a-zA-Z0-9_-]{1,36}"


def _role_policy_document(ctx) -> str:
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


def _shaped(value, pattern: str, what: str) -> str:
    """``value`` once it is a string matching the documented id ``pattern``."""
    assert isinstance(value, str) and re.fullmatch(pattern, value), (
        f"the {what} id is {type(value).__name__} of length {len(str(value))}, "
        f"not one matching {pattern}"
    )
    return value


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple:
    """``(code, message)`` of the error ``fn`` raises; a call that succeeds raises AssertionError."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _execution_role(ctx) -> str:
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-dzmeta-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "datazone.amazonaws.com"},
            "Action": ["sts:AssumeRole", "sts:TagSession", "sts:SetContext"],
            "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
        }],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName=_ROLE_POLICY,
                        PolicyDocument=_role_policy_document(ctx))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName=_ROLE_POLICY), "NoSuchEntity"))
    return arn


def _domain_status(dz, domain_id):
    """The domain's status as ListDomains reports it, or None once it is no longer listed."""
    kwargs = {}
    while True:
        page = dz.list_domains(**kwargs)
        for item in page["items"]:
            if item["id"] == domain_id:
                return item["status"]
        if not page.get("nextToken"):
            return None
        kwargs["nextToken"] = page["nextToken"]


def _remove_domain(dz, domain_id) -> None:
    """Delete the domain and wait until it is gone, so its role outlives every use of it."""
    try:
        dz.delete_domain(identifier=domain_id, skipDeletionCheck=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + 300
    status = "unknown"
    while time.monotonic() < deadline:
        status = _domain_status(dz, domain_id)
        if status in (None, "DELETED"):
            return
        time.sleep(2)
    raise AssertionError(f"domain was still {status!r} after 300 s of deletion")


def _new_domain(ctx, dz) -> str:
    role_arn = _execution_role(ctx)
    domain_id = None
    # the new role's trust policy may take a few seconds to reach DataZone
    for attempt in range(10):
        try:
            domain_id = _shaped(dz.create_domain(
                name=ctx.unique_name("sim2real-dzmeta-"), domainExecutionRole=role_arn,
                tags={"sim2real": CHECK},
            )["id"], _DOMAIN_ID, "new domain")
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in ("ValidationException", "AccessDeniedException"):
                raise
            if attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 16))
    ctx.on_cleanup(lambda: _remove_domain(dz, domain_id))
    deadline = time.monotonic() + 300
    status = None
    while time.monotonic() < deadline:
        status = dz.get_domain(identifier=domain_id)["status"]
        if status == "AVAILABLE":
            return domain_id
        if status == "CREATION_FAILED":
            break
        time.sleep(2)
    raise AssertionError(f"domain did not become AVAILABLE; last status {status!r}")


def _project(ctx, dz, domain_id) -> str:
    project_id = None
    # DataZone assumes the new execution role here, which may still be propagating
    for attempt in range(10):
        try:
            project_id = _shaped(dz.create_project(
                domainIdentifier=domain_id, name=ctx.unique_name("sim2real-dzmeta-proj-"))["id"],
                _RESOURCE_ID, "new project")
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 16))
    ctx.on_cleanup(_teardown(
        lambda: dz.delete_project(domainIdentifier=domain_id, identifier=project_id),
        "ResourceNotFoundException"))
    return project_id


def _table_asset(ctx, dz, domain_id, project_id, table: str) -> str:
    """A Glue table asset described only by its catalog form; no Glue table is read."""
    database = "sim2real_sales"
    form = {
        "tableName": table,
        "region": ctx.region,
        "catalogId": ctx.account,
        "databaseName": database,
        "tableArn": f"arn:aws:glue:{ctx.region}:{ctx.account}:table/{database}/{table}",
        "columns": [
            {"columnName": "order_id", "dataType": "string"},
            {"columnName": "order_total", "dataType": "double"},
        ],
    }
    asset_id = _shaped(dz.create_asset(
        domainIdentifier=domain_id,
        name=ctx.unique_name("sim2real-dzmeta-asset-"),
        typeIdentifier="amazon.datazone.GlueTableAssetType",
        owningProjectIdentifier=project_id,
        formsInput=[{
            "formName": "GlueTableForm",
            "typeIdentifier": "amazon.datazone.GlueTableFormType",
            "content": json.dumps(form),
        }],
    )["id"], _RESOURCE_ID, "new asset")
    ctx.on_cleanup(_teardown(
        lambda: dz.delete_asset(domainIdentifier=domain_id, identifier=asset_id),
        "ResourceNotFoundException"))
    return asset_id


def _start(dz, domain_id, project_id, asset_id) -> str:
    return _shaped(dz.start_metadata_generation_run(
        domainIdentifier=domain_id, owningProjectIdentifier=project_id,
        types=["BUSINESS_DESCRIPTIONS"], target={"type": "ASSET", "identifier": asset_id},
    )["id"], _RESOURCE_ID, "metadata generation run")


def _settled(dz, domain_id, run_id) -> str:
    deadline = time.monotonic() + 420
    status = None
    while time.monotonic() < deadline:
        status = dz.get_metadata_generation_run(domainIdentifier=domain_id, identifier=run_id)[
            "status"]
        if status in _TERMINAL:
            return status
        time.sleep(2)
    raise AssertionError(f"metadata generation run still {status!r} after 420 s")


@tags("axis:rejection", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A metadata generation run that has SUCCEEDED cannot be canceled and stays SUCCEEDED; a run
    canceled right after it starts ends CANCELED, unless it SUCCEEDED first, and a repeated cancel
    is answered as that terminal state allows.
    """
    dz = ctx.client("datazone")
    domain_id = _new_domain(ctx, dz)
    project_id = _project(ctx, dz, domain_id)
    succeeded_refusal = (
        "ValidationException",
        "The MetadataGenerationRun in SUCCEEDED status cannot be canceled.",
    )

    finished_asset = _table_asset(ctx, dz, domain_id, project_id, "orders_finished")
    finished = _start(dz, domain_id, project_id, finished_asset)
    status = _settled(dz, domain_id, finished)
    assert status == "SUCCEEDED", f"the uninterrupted run ended {status!r}, expected 'SUCCEEDED'"

    got = _refusal(lambda: dz.cancel_metadata_generation_run(
        domainIdentifier=domain_id, identifier=finished))
    assert got == succeeded_refusal, (
        f"canceling the succeeded run was answered {got!r}, expected {succeeded_refusal!r}"
    )
    after = dz.get_metadata_generation_run(domainIdentifier=domain_id, identifier=finished)["status"]
    assert after == "SUCCEEDED", f"the refused cancel moved the succeeded run to {after!r}"

    stopped_asset = _table_asset(ctx, dz, domain_id, project_id, "orders_stopped")
    stopped = _start(dz, domain_id, project_id, stopped_asset)
    # the run may finish before the cancel arrives; either order is one AWS can produce
    try:
        dz.cancel_metadata_generation_run(domainIdentifier=domain_id, identifier=stopped)
        canceled = True
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
        assert got == succeeded_refusal, (
            f"canceling the just-started run was answered {got!r}; only {succeeded_refusal!r} "
            "may refuse it"
        )
        canceled = False
    status = _settled(dz, domain_id, stopped)
    allowed = ("CANCELED", "SUCCEEDED") if canceled else ("SUCCEEDED",)
    assert status in allowed, (
        f"the run whose cancel was {'accepted' if canceled else 'refused'} ended {status!r}, "
        f"expected one of {allowed!r}"
    )

    if status == "CANCELED":
        dz.cancel_metadata_generation_run(domainIdentifier=domain_id, identifier=stopped)
    else:
        got = _refusal(lambda: dz.cancel_metadata_generation_run(
            domainIdentifier=domain_id, identifier=stopped))
        assert got == succeeded_refusal, (
            f"canceling the run again once it SUCCEEDED was answered {got!r}"
        )
    after = dz.get_metadata_generation_run(domainIdentifier=domain_id, identifier=stopped)["status"]
    assert after == status, f"a repeated cancel moved the {status} run to {after!r}"

    # an id of an issued run's length and alphabet that no run in the new domain carries
    unissued = "0" * len(finished)
    assert unissued not in (finished, stopped), "the unissued run id collides with an issued one"
    got = _refusal(lambda: dz.cancel_metadata_generation_run(
        domainIdentifier=domain_id, identifier=unissued))
    expected = ("ResourceNotFoundException", "Requested prediction cannot be found in domain")
    assert got == expected, f"canceling a run id never issued was answered {got!r}"

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
