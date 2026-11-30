"""query-graph-misordered-match-clauses-rejected."""
from __future__ import annotations

import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "query-graph-misordered-match-clauses-rejected"
GROUP = "lineage"
SERVICES = ["datazone"]

_ROLE_POLICY = "AmazonDataZoneDomainExecutionRolePolicy"
_DATASETS = "s3://sim2real-graph-bucket"
_JOBS = "sim2real-graph-jobs"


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
    name = ctx.unique_name("sim2real-dzgraph-")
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
                name=ctx.unique_name("sim2real-dzgraph-"), domainExecutionRole=role_arn,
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


def _post_run(dz, domain_id, job: str) -> str:
    event = {
        "eventType": "COMPLETE",
        "eventTime": time.strftime("%Y-%m-%dT%H:%M:%S.000Z", time.gmtime()),
        "producer": "https://example.com/lineage-producer",
        # side-channel: the OpenLineage schema identifier the event declares; nothing dials it
        "schemaURL": "https://openlineage.io/spec/2-0-2/OpenLineage.json#/definitions/RunEvent",
        "run": {"runId": str(uuid.uuid4())},
        "job": {"namespace": _JOBS, "name": job},
        "inputs": [{"namespace": _DATASETS, "name": f"{job}-raw"}],
        "outputs": [{"namespace": _DATASETS, "name": f"{job}-curated"}],
    }
    event_id = None
    # the domain's first lineage call may still meet its role propagating
    for attempt in range(10):
        try:
            event_id = dz.post_lineage_event(
                domainIdentifier=domain_id, event=json.dumps(event).encode())["id"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 16))
    deadline = time.monotonic() + 180
    status = None
    while time.monotonic() < deadline:
        status = dz.get_lineage_event(domainIdentifier=domain_id, identifier=event_id)[
            "processingStatus"]
        if status in ("SUCCESS", "FAILED"):
            break
        time.sleep(2)
    assert status == "SUCCESS", f"the run event ended processing as {status!r}, expected 'SUCCESS'"
    return event_id


def _downstream(dz, domain_id, node_id) -> list:
    match = [
        {"entityPattern": {"entityType": "LINEAGE_NODE", "identifier": node_id}},
        {"relationPattern": {"relationType": "LINEAGE", "relationDirection": "OUT"}},
    ]
    found, kwargs = [], {}
    while True:
        page = dz.query_graph(domainIdentifier=domain_id, match=match, **kwargs)
        found.extend(item["lineageNode"]["sourceIdentifier"] for item in page["items"])
        if not page.get("nextToken"):
            return sorted(found)
        kwargs["nextToken"] = page["nextToken"]


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """QueryGraph refuses a relation pattern first, two entity patterns and three clauses with
    ValidationException, while an entity pattern then a relation pattern walks the posted lineage.
    """
    dz = ctx.client("datazone")
    domain_id = _new_domain(ctx, dz)
    job = ctx.unique_name("sim2real-graph-")
    _post_run(dz, domain_id, job)

    source = dz.get_lineage_node(domainIdentifier=domain_id, identifier=f"{_DATASETS}/{job}-raw")
    _shaped(source["id"], _RESOURCE_ID, "input dataset node")
    entity = {"entityPattern": {"entityType": "LINEAGE_NODE", "identifier": source["id"]}}
    relation = {"relationPattern": {"relationType": "LINEAGE", "relationDirection": "OUT"}}

    # the graph index may trail the processed event, so the control polls until it converges
    deadline = time.monotonic() + 120
    control = _downstream(dz, domain_id, source["id"])
    while not control and time.monotonic() < deadline:
        time.sleep(2)
        control = _downstream(dz, domain_id, source["id"])
    assert control == [f"{_JOBS}.{job}"], (
        f"one hop downstream of the input dataset gave {control!r}, expected only its job node"
    )

    got = _refusal(lambda: dz.query_graph(domainIdentifier=domain_id, match=[relation, entity]))
    assert got == ("ValidationException", "First Match Clause must be an EntityPattern"), (
        f"a relation pattern placed first was answered {got!r}"
    )

    got = _refusal(lambda: dz.query_graph(domainIdentifier=domain_id, match=[entity, entity]))
    assert got == ("ValidationException", "Second Match Clause must be a RelationPattern"), (
        f"two entity patterns were answered {got!r}"
    )

    got = _refusal(lambda: dz.query_graph(
        domainIdentifier=domain_id, match=[entity, relation, relation]))
    expected = (
        "ValidationException",
        "1 validation error detected: Value at 'match' failed to satisfy constraint: "
        "Member must have length less than or equal to 2",
    )
    assert got == expected, f"three match clauses were answered {got!r}, expected {expected!r}"

    again = _downstream(dz, domain_id, source["id"])
    assert again == control, (
        f"the well-formed query returned {again!r} after the refusals, first {control!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
