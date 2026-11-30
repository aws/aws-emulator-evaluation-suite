"""query-graph-pages-upstream-jobs-after-write."""
from __future__ import annotations

import datetime
import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "query-graph-pages-upstream-jobs-after-write"
GROUP = "lineage-graph"
SERVICES = ["datazone"]

_EXEC_POLICY = "AmazonDataZoneDomainExecutionRolePolicy"
_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "datazone.amazonaws.com"},
        "Action": ["sts:AssumeRole", "sts:TagSession", "sts:SetContext"],
    }],
}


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


def _domain_listed(dz, domain_id: str) -> bool:
    for page in dz.get_paginator("list_domains").paginate():
        for item in page["items"]:
            if item["id"] == domain_id and item["status"] != "DELETED":
                return True
    return False


def _remove_domain(dz, domain_id: str) -> None:
    """Delete the domain and wait until ListDomains no longer shows it, so its role outlives it."""
    try:
        dz.delete_domain(identifier=domain_id, skipDeletionCheck=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + 240
    while _domain_listed(dz, domain_id):
        if time.monotonic() > deadline:
            raise AssertionError(f"domain {domain_id!r} still listed 240 s after DeleteDomain")
        time.sleep(2)


def _new_domain(ctx, dz, iam) -> str:
    role = ctx.unique_name("sim2real-dzpg-role-")
    iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName=_EXEC_POLICY,
                        PolicyDocument=_exec_policy_document(ctx))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName=_EXEC_POLICY), "NoSuchEntity"
    ))
    role_arn = iam.get_role(RoleName=role)["Role"]["Arn"]

    name = ctx.unique_name("sim2real-dzpg-")
    created = None
    for attempt in range(10):
        try:
            created = dz.create_domain(
                name=name, domainExecutionRole=role_arn, tags={"sim2real": CHECK}
            )
            break
        except ClientError as exc:
            # a new role is not assumable by DataZone until IAM has propagated it
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 * (attempt + 1), 8))
    domain_id = created["id"]
    ctx.on_cleanup(lambda: _remove_domain(dz, domain_id))

    deadline = time.monotonic() + 300
    while True:
        status = dz.get_domain(identifier=domain_id)["status"]
        if status == "AVAILABLE":
            return domain_id
        assert status == "CREATING", f"domain went to {status!r} instead of AVAILABLE"
        assert time.monotonic() < deadline, f"domain still {status!r} after 300 s"
        time.sleep(2)


def _post_run(dz, domain_id: str, namespace: str, job: str) -> str:
    """Post one completed OpenLineage run of ``job`` reading ``src`` and writing ``dst``."""
    event = {
        "eventType": "COMPLETE",
        "eventTime": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z"),
        "producer": "https://example.com/lineage-producer",
        "schemaURL": "https://example.com/openlineage/2-0-2/OpenLineage.json#/definitions/RunEvent",
        "run": {"runId": str(uuid.uuid5(uuid.NAMESPACE_URL, f"{namespace}/{job}"))},
        "job": {"namespace": namespace, "name": job},
        "inputs": [{"namespace": namespace, "name": "src"}],
        "outputs": [{"namespace": namespace, "name": "dst"}],
    }
    return dz.post_lineage_event(domainIdentifier=domain_id, event=json.dumps(event).encode())["id"]


def _processed(dz, domain_id: str, event_id: str) -> str:
    deadline = time.monotonic() + 180
    while True:
        status = dz.get_lineage_event(domainIdentifier=domain_id, identifier=event_id)["processingStatus"]
        if status in ("SUCCESS", "FAILED"):
            return status
        assert time.monotonic() < deadline, f"lineage event still {status!r} after 180 s"
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Runs posted just before are read back: QueryGraph pages one item at a time through every job
    that wrote a dataset, each exactly once, and each job node links down to that dataset's node.
    """
    dz = ctx.client("datazone")
    iam = ctx.client("iam")
    domain_id = _new_domain(ctx, dz, iam)
    namespace = ctx.unique_name("sim2real-qgpage-")
    jobs = ("ingest", "cleanse", "aggregate")

    for event_id in [_post_run(dz, domain_id, namespace, job) for job in jobs]:
        status = _processed(dz, domain_id, event_id)
        assert status == "SUCCESS", f"lineage event processing ended {status!r}"

    match = [
        {"entityPattern": {"entityType": "LINEAGE_NODE", "identifier": f"{namespace}/dst"}},
        {"relationPattern": {"relationType": "LINEAGE", "relationDirection": "IN"}},
    ]
    want = sorted(f"{namespace}.{job}" for job in jobs)
    deadline = time.monotonic() + 120
    while True:
        paged, pages, token = [], 0, None
        while True:
            kwargs = {"nextToken": token} if token else {}
            page = dz.query_graph(domainIdentifier=domain_id, match=match, maxResults=1, **kwargs)
            pages += 1
            assert len(page["items"]) <= 1, f"maxResults=1 returned {len(page['items'])} items"
            paged.extend(i["lineageNode"] for i in page["items"])
            token = page.get("nextToken")
            if not token:
                break
            assert pages < 10, f"paging three upstream jobs did not end after {pages} pages"
        names = [n["sourceIdentifier"] for n in paged]
        if sorted(set(names)) == want:
            break
        assert time.monotonic() < deadline, f"paged upstream of dst read {names!r}, want {want!r}"
        time.sleep(2)

    assert sorted(names) == want, f"paging returned a job more than once: {names!r}"
    types = {n["typeName"] for n in paged}
    assert types == {"amazon.datazone.JobLineageNodeType"}, f"upstream nodes had types {sorted(types)!r}"

    dst = dz.get_lineage_node(domainIdentifier=domain_id, identifier=f"{namespace}/dst")
    assert dst["sourceIdentifier"] == f"{namespace}/dst", f"GetLineageNode read {dst['sourceIdentifier']!r}"
    for node in paged:
        assert dst["id"] in node.get("downstreamLineageNodeIds", []), (
            f"job {node['sourceIdentifier']!r} lists downstream {node.get('downstreamLineageNodeIds')!r}, "
            "missing the dst node"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
