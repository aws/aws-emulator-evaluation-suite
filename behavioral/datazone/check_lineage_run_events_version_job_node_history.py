"""lineage-run-events-version-job-node-history."""
from __future__ import annotations

import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "lineage-run-events-version-job-node-history"
GROUP = "lineage"
SERVICES = ["datazone"]

_ROLE_POLICY = "AmazonDataZoneDomainExecutionRolePolicy"
_DATASETS = "s3://sim2real-hist-bucket"
_JOBS = "sim2real-hist-jobs"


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


def _execution_role(ctx) -> str:
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-dzhist-")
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
                name=ctx.unique_name("sim2real-dzhist-"), domainExecutionRole=role_arn,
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


def _post_run(dz, domain_id, job: str, inputs: list, stamp: str) -> str:
    """Post one COMPLETE run of ``job`` reading ``inputs`` into its curated dataset; its runId."""
    run_id = str(uuid.uuid4())
    event = {
        "eventType": "COMPLETE",
        "eventTime": stamp,
        "producer": "https://example.com/lineage-producer",
        # side-channel: the OpenLineage schema identifier the event declares; nothing dials it
        "schemaURL": "https://openlineage.io/spec/2-0-2/OpenLineage.json#/definitions/RunEvent",
        "run": {"runId": run_id},
        "job": {"namespace": _JOBS, "name": job},
        "inputs": [{"namespace": _DATASETS, "name": name} for name in inputs],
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
    return run_id


def _history_page(dz, domain_id, node_id) -> list:
    found, kwargs = [], {}
    while True:
        page = dz.list_lineage_node_history(domainIdentifier=domain_id, identifier=node_id, **kwargs)
        found.extend(page["nodes"])
        if not page.get("nextToken"):
            return found
        kwargs["nextToken"] = page["nextToken"]


def _history(dz, domain_id, node_id) -> list:
    """The node's versions, polled until both posted runs are visible or 120 s pass."""
    deadline = time.monotonic() + 120
    found = _history_page(dz, domain_id, node_id)
    while len(found) < 2 and time.monotonic() < deadline:
        time.sleep(2)
        found = _history_page(dz, domain_id, node_id)
    return found


def _sources(dz, domain_id, refs: list) -> list:
    """sourceIdentifiers of the referenced lineage nodes, sorted."""
    names = []
    for ref in refs:
        node = dz.get_lineage_node(domainIdentifier=domain_id, identifier=ref["id"])
        names.append(node["sourceIdentifier"])
    return sorted(names)


def _stamps(versions: list) -> list:
    return sorted(v["eventTimestamp"].strftime("%Y-%m-%dT%H:%M:%S.000Z") for v in versions)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """Each OpenLineage run event versions the output dataset node and adds a run node to the job's
    history; the latest version links the newest run's inputs, a read at the first time the first.
    """
    dz = ctx.client("datazone")
    domain_id = _new_domain(ctx, dz)
    job = ctx.unique_name("sim2real-hist-")
    first_at = time.strftime("%Y-%m-%dT%H:%M:%S.000Z", time.gmtime(time.time() - 120))
    second_at = time.strftime("%Y-%m-%dT%H:%M:%S.000Z", time.gmtime(time.time() - 60))
    orders = f"{_DATASETS}/{job}-orders"
    refunds = f"{_DATASETS}/{job}-refunds"
    curated = f"{_DATASETS}/{job}-curated"

    first_run = _post_run(dz, domain_id, job, [f"{job}-orders"], first_at)
    second_run = _post_run(dz, domain_id, job, [f"{job}-orders", f"{job}-refunds"], second_at)

    output = dz.get_lineage_node(domainIdentifier=domain_id, identifier=curated)
    _shaped(output["id"], _RESOURCE_ID, "curated dataset node")
    versions = _history(dz, domain_id, output["id"])
    assert _stamps(versions) == [first_at, second_at], (
        f"the curated dataset has versions at {_stamps(versions)!r}, expected one per run"
    )
    assert {v["id"] for v in versions} == {output["id"]}, (
        f"the curated dataset's versions carry {len({v['id'] for v in versions})} node id(s), not one"
    )

    feeding = _sources(dz, domain_id, output["upstreamNodes"])
    assert feeding == [f"{_JOBS}.{job}/{second_run}"], (
        f"the latest curated version is fed by {feeding!r}, expected the second run's node"
    )
    latest_run = dz.get_lineage_node(
        domainIdentifier=domain_id, identifier=output["upstreamNodes"][0]["id"])
    read = _sources(dz, domain_id, latest_run["upstreamNodes"])
    assert read == sorted([orders, refunds]), f"the second run reads {read!r}, expected both inputs"

    job_node = dz.get_lineage_node(domainIdentifier=domain_id, identifier=f"{_JOBS}.{job}")
    runs = _history(dz, domain_id, _shaped(job_node["id"], _RESOURCE_ID, "job node"))
    kinds = {r["typeName"] for r in runs}
    assert kinds == {"amazon.datazone.JobRunLineageNodeType"}, f"the job history lists types {kinds!r}"
    assert _stamps(runs) == [first_at, second_at], (
        f"the job history lists runs at {_stamps(runs)!r}, expected one per posted run"
    )
    for r in runs:
        _shaped(r["id"], _RESOURCE_ID, "job run node")
    assert len({r["id"] for r in runs}) == 2, f"the job's two runs share node ids: {runs!r}"

    earlier = dz.get_lineage_node(domainIdentifier=domain_id, identifier=output["id"],
                                  eventTimestamp=first_at)
    feeding = _sources(dz, domain_id, earlier["upstreamNodes"])
    assert feeding == [f"{_JOBS}.{job}/{first_run}"], (
        f"the curated dataset read at the first run's time is fed by {feeding!r}"
    )
    first_node = dz.get_lineage_node(
        domainIdentifier=domain_id, identifier=earlier["upstreamNodes"][0]["id"])
    read = _sources(dz, domain_id, first_node["upstreamNodes"])
    assert read == [orders], f"the first run reads {read!r}, expected only {orders!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
