"""authorize-data-share-adx-rejected-unless-the-share-is-managed-by-adx."""

from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "authorize-data-share-adx-rejected-unless-the-share-is-managed-by-adx"
GROUP = "datasharing"
SERVICES = ["dataexchange", "redshift"]

_NODE = "ra3.large"
_DB = "dev"
_OWNER = "sharer"
_ADX = "ADX"
_PLAIN = "plainreadings"
_MANAGED = "adxreadings"
_SQL_DONE = ("FINISHED", "FAILED", "ABORTED")
_JOB_FAILED = ("ERROR", "CANCELLED", "TIMED_OUT")
_SLR_PENDING = ("InvalidParameterValue", "Unable to assume the SLR on the customer account")
_NOT_AVAILABLE = "The data share isn't available because it doesn't exist."
_NO_SUCH_ARN = (
    "The datashare Amazon Resource Name (ARN) isn't valid because the ARN doesn't exist. "
    "Use a valid datashare ARN."
)
_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
_HEX_ID = r"(?:[0-9a-f]{8}|[0-9a-f]{17})"
_DX_ID = r"[a-zA-Z0-9]{30,40}"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises.

    Only the resource's own ``not_found`` codes mean it is gone.
    """

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _left(ctx, margin: float = 120.0, cap: float = 1500.0) -> float:
    """Seconds a wait may take: ``cap``, held under the check's remaining time."""
    left = ctx.time_left()
    return cap if left is None else max(30.0, min(cap, left - margin))


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises instead."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    listed = [
        (a.get("ConsumerIdentifier"), a.get("Status"))
        for a in answer.get("DataShareAssociations", [])
    ]
    raise AssertionError(f"the call was accepted, answering associations {listed!r}")


def _vpc_delete(delete, gone: str):
    """Run ``delete`` for a subnet or VPC, waiting while a removed cluster still holds an interface."""

    def undo() -> None:
        pause = 2.0
        for attempt in range(9):
            try:
                delete()
                return
            except ClientError as exc:
                code = exc.response["Error"]["Code"]
                if code == gone:
                    return
                if code != "DependencyViolation" or attempt == 8:
                    raise
            time.sleep(pause)
            pause = min(pause * 2, 60.0)

    return undo


def _state(rs, cluster: str) -> str:
    try:
        found = rs.describe_clusters(ClusterIdentifier=cluster)["Clusters"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ClusterNotFound":
            return "absent"
        raise
    return found[0]["ClusterStatus"]


def _await_cluster(rs, cluster: str, wanted: str, budget_s: float) -> None:
    """Poll the cluster until it reports ``wanted``, backing off from 2 s to 30 s."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        now = _state(rs, cluster)
        if now == wanted:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"cluster is {now!r} after {budget_s:.0f}s, waiting for {wanted!r}")
        time.sleep(pause)
        pause = min(pause * 2, 30.0)


def _create_cluster(rs, **request) -> None:
    """CreateCluster, retried while the service-linked role Redshift creates on first use propagates."""
    pause = 2.0
    for attempt in range(9):
        try:
            rs.create_cluster(**request)
            return
        except ClientError as exc:
            err = exc.response["Error"]
            if attempt == 8 or (err["Code"], err["Message"]) != _SLR_PENDING:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 32.0)


def _remove_cluster(rs, cluster: str) -> None:
    try:
        rs.delete_cluster(ClusterIdentifier=cluster, SkipFinalClusterSnapshot=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ClusterNotFound":
            raise
    _await_cluster(rs, cluster, "absent", 1200.0)


def _run_sql(data, cluster: str, statements: list[str], budget_s: float = 300.0) -> dict:
    """Run statements as one Data API batch, or one alone; return the terminal description."""
    where = {"ClusterIdentifier": cluster, "Database": _DB, "DbUser": _OWNER}
    if len(statements) == 1:
        sid = data.execute_statement(Sql=statements[0], **where)["Id"]
    else:
        sid = data.batch_execute_statement(Sqls=statements, **where)["Id"]
    deadline = time.monotonic() + budget_s
    while True:
        desc = data.describe_statement(Id=sid)
        if desc["Status"] in _SQL_DONE:
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"SQL batch is {desc['Status']!r} after {budget_s:.0f}s")
        time.sleep(2)


def _view_until(rs, namespace: str, share_arn: str, wanted: list, budget_s: float = 120.0) -> list:
    """Poll the producer view of ``share_arn`` until it equals ``wanted``; return the last read."""
    deadline = time.monotonic() + budget_s
    while True:
        seen = _view(rs, namespace, share_arn)
        if seen == wanted or time.monotonic() > deadline:
            return seen
        time.sleep(2)


def _view(rs, namespace: str, share_arn: str) -> list:
    """``(ManagedBy, consumers)`` of each producer-listed share whose ARN is ``share_arn``."""
    return [
        (s.get("ManagedBy"), _consumers(s))
        for page in rs.get_paginator("describe_data_shares_for_producer").paginate(
            ProducerArn=namespace
        )
        for s in page["DataShares"]
        if s["DataShareArn"] == share_arn
    ]


def _consumers(share: dict) -> list[tuple]:
    return sorted(
        (a.get("ConsumerIdentifier"), a.get("Status"))
        for a in share.get("DataShareAssociations", [])
    )


def _finished_job(dx, job_id: str, budget_s: float) -> dict:
    """Poll GetJob until COMPLETED; a failed terminal state raises with its errors."""
    deadline = time.monotonic() + budget_s
    while True:
        job = dx.get_job(JobId=job_id)
        if job["State"] == "COMPLETED":
            return job
        if job["State"] in _JOB_FAILED:
            raise AssertionError(f"import job ended {job['State']!r}: {job.get('Errors')!r}")
        if time.monotonic() > deadline:
            raise AssertionError(f"import job is {job['State']!r} after {budget_s:.0f}s")
        time.sleep(2)


def _drop_data_set(dx, data_set: str) -> None:
    """Delete every revision's assets, the revisions, then the data set."""
    try:
        revisions = [
            r["Id"]
            for page in dx.get_paginator("list_data_set_revisions").paginate(DataSetId=data_set)
            for r in page["Revisions"]
        ]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    for rev in revisions:
        assets = [
            a["Id"]
            for page in dx.get_paginator("list_revision_assets").paginate(
                DataSetId=data_set, RevisionId=rev
            )
            for a in page["Assets"]
        ]
        for asset in assets:
            _teardown(
                lambda a=asset, r=rev: dx.delete_asset(DataSetId=data_set, RevisionId=r, AssetId=a),
                "ResourceNotFoundException",
            )()
        _teardown(
            lambda r=rev: dx.delete_revision(DataSetId=data_set, RevisionId=r),
            "ResourceNotFoundException",
        )()
    _teardown(lambda: dx.delete_data_set(DataSetId=data_set), "ResourceNotFoundException")()


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """AuthorizeDataShare with the ADX keyword is refused for a datashare not created MANAGEDBY ADX,
    while its MANAGEDBY ADX twin is authorized for ADX and imports into a Data Exchange data set.

    Reference: https://docs.aws.amazon.com/redshift/latest/dg/adx-getting-started-producer.html
    Reference: https://docs.aws.amazon.com/data-exchange/latest/userguide/import-RS-asset.html
    """
    rs = ctx.client("redshift")
    data = ctx.client("redshift-data")
    dx = ctx.client("dataexchange")
    ec2 = ctx.client("ec2")
    label = [{"Key": "sim2real", "Value": CHECK}]

    zones = {
        az["Name"]
        for page in rs.get_paginator("describe_orderable_cluster_options").paginate(
            NodeType=_NODE
        )
        for option in page["OrderableClusterOptions"]
        for az in option["AvailabilityZones"]
    }
    open_zones = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}]
        )["AvailabilityZones"]
        if z["ZoneName"] in zones
    )
    assert open_zones, f"no available zone offers {_NODE}; it is orderable in {sorted(zones)!r}"

    vpc_id = ec2.create_vpc(
        CidrBlock="10.71.0.0/16", TagSpecifications=[{"ResourceType": "vpc", "Tags": label}]
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(
        _vpc_delete(lambda v=vpc_id: ec2.delete_vpc(VpcId=v), "InvalidVpcID.NotFound")
    )
    assert re.fullmatch(f"vpc-{_HEX_ID}", vpc_id), "CreateVpc answered a VpcId not shaped vpc-<hex>"
    subnet_id = ec2.create_subnet(
        VpcId=vpc_id, CidrBlock="10.71.8.0/24", AvailabilityZone=open_zones[0],
        TagSpecifications=[{"ResourceType": "subnet", "Tags": label}],
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(
        _vpc_delete(lambda s=subnet_id: ec2.delete_subnet(SubnetId=s), "InvalidSubnetID.NotFound")
    )
    assert re.fullmatch(f"subnet-{_HEX_ID}", subnet_id), (
        "CreateSubnet answered a SubnetId not shaped subnet-<hex>"
    )

    subnets = ctx.unique_name("sim2real-xsvc-adxnet-").lower()
    rs.create_cluster_subnet_group(
        ClusterSubnetGroupName=subnets, Description="sim2real ADX producer network",
        SubnetIds=[subnet_id], Tags=label,
    )
    ctx.on_cleanup(
        _teardown(
            lambda g=subnets: rs.delete_cluster_subnet_group(ClusterSubnetGroupName=g),
            "ClusterSubnetGroupNotFoundFault",
        )
    )
    cluster = ctx.unique_name("sim2real-xsvc-adx-").lower()
    ctx.on_cleanup(lambda c=cluster: _remove_cluster(rs, c))
    _create_cluster(
        rs,
        ClusterIdentifier=cluster, ClusterType="single-node", NodeType=_NODE,
        MasterUsername=_OWNER, ManageMasterPassword=True, DBName=_DB,
        ClusterSubnetGroupName=subnets, PubliclyAccessible=False, Tags=label,
    )
    _await_cluster(rs, cluster, "available", _left(ctx, margin=900.0))

    namespace = rs.describe_clusters(ClusterIdentifier=cluster)["Clusters"][0][
        "ClusterNamespaceArn"
    ]
    form = rf"arn:aws[a-z-]*:redshift:{re.escape(ctx.region)}:{ctx.account}:namespace:{_UUID}"
    assert re.fullmatch(form, namespace), "the namespace ARN is not <partition>:redshift:<region>:<account>:namespace:<uuid>"
    plain_arn = namespace.replace(":namespace:", ":datashare:", 1) + f"/{_PLAIN}"
    managed_arn = namespace.replace(":namespace:", ":datashare:", 1) + f"/{_MANAGED}"

    # CREATE DATASHARE ... MANAGEDBY ADX refuses to run inside a transaction, so it runs alone.
    for step in (
        [
            "CREATE TABLE public.readings (sensor INT, reading INT)",
            "INSERT INTO public.readings VALUES (1, 40), (2, 75)",
            f"CREATE DATASHARE {_PLAIN}",
            f"ALTER DATASHARE {_PLAIN} ADD SCHEMA public",
            f"ALTER DATASHARE {_PLAIN} ADD TABLE public.readings",
        ],
        [f"CREATE DATASHARE {_MANAGED} MANAGEDBY ADX"],
        [
            f"ALTER DATASHARE {_MANAGED} ADD SCHEMA public",
            f"ALTER DATASHARE {_MANAGED} ADD TABLE public.readings",
        ],
    ):
        built = _run_sql(data, cluster, step)
        assert built["Status"] == "FINISHED", (
            f"the datashare SQL ended {built['Status']!r}: {built.get('Error')!r}"
        )
    for arn in (plain_arn, managed_arn):
        ctx.on_cleanup(
            _teardown(
                lambda a=arn: rs.deauthorize_data_share(DataShareArn=a, ConsumerIdentifier=_ADX),
                "InvalidDataShareFault",
            )
        )

    pending = [(_ADX, [(_ADX, "PENDING_AUTHORIZATION")])]
    listed = _view_until(rs, namespace, managed_arn, pending)
    assert listed == pending, (
        f"the MANAGEDBY ADX share lists for its producer as {listed!r}, expected {pending!r}"
    )
    unlisted = _view(rs, namespace, plain_arn)
    assert unlisted == [], f"the plain share, with no consumer, lists as {unlisted!r}"

    refused = _refusal(
        lambda: rs.authorize_data_share(DataShareArn=plain_arn, ConsumerIdentifier=_ADX)
    )
    assert refused == ("InvalidDataShareFault", _NOT_AVAILABLE), (
        f"authorizing ADX on a share not managed by ADX gave {refused!r}"
    )
    still = _view(rs, namespace, plain_arn)
    assert still == [], f"after the refused authorize the plain share lists as {still!r}"
    by_arn = _refusal(lambda: rs.describe_data_shares(DataShareArn=plain_arn))
    assert by_arn == ("InvalidDataShareFault", _NO_SUCH_ARN), (
        f"reading the plain share by ARN after the refused authorize gave {by_arn!r}"
    )

    granted = rs.authorize_data_share(DataShareArn=managed_arn, ConsumerIdentifier=_ADX)
    answer = (
        granted.get("DataShareArn") == managed_arn,
        granted.get("ProducerArn") == namespace,
        granted.get("ManagedBy"),
        _consumers(granted),
    )
    assert answer == (True, True, _ADX, [(_ADX, "AUTHORIZED")]), (
        f"authorizing ADX on the MANAGEDBY ADX share answered "
        f"(own share, own producer, ManagedBy, consumers) {answer!r}"
    )
    authorized = [(_ADX, [(_ADX, "AUTHORIZED")])]
    after = _view_until(rs, namespace, managed_arn, authorized)
    assert after == authorized, f"after authorizing, the producer view is {after!r}"

    data_set = dx.create_data_set(
        AssetType="REDSHIFT_DATA_SHARE", Name=ctx.unique_name("sim2real-xsvc-adxset-"),
        Description="sim2real ADX datashare import", Tags={"sim2real": CHECK},
    )["Id"]
    ctx.on_cleanup(lambda d=data_set: _drop_data_set(dx, d))
    assert re.fullmatch(_DX_ID, data_set), "CreateDataSet answered an Id outside [a-zA-Z0-9]{30,40}"
    revision = dx.create_revision(DataSetId=data_set, Tags={"sim2real": CHECK})["Id"]
    assert re.fullmatch(_DX_ID, revision), "CreateRevision answered an Id outside [a-zA-Z0-9]{30,40}"
    job_id = dx.create_job(
        Type="IMPORT_ASSETS_FROM_REDSHIFT_DATA_SHARES",
        Details={
            "ImportAssetsFromRedshiftDataShares": {
                "AssetSources": [{"DataShareArn": managed_arn}],
                "DataSetId": data_set,
                "RevisionId": revision,
            }
        },
    )["Id"]
    assert re.fullmatch(_DX_ID, job_id), "CreateJob answered an Id outside [a-zA-Z0-9]{30,40}"
    dx.start_job(JobId=job_id)
    _finished_job(dx, job_id, _left(ctx, margin=900.0, cap=600.0))
    imported = [
        (a["AssetType"], a["AssetDetails"].get("RedshiftDataShareAsset", {}).get("Arn") == managed_arn)
        for page in dx.get_paginator("list_revision_assets").paginate(
            DataSetId=data_set, RevisionId=revision
        )
        for a in page["Assets"]
    ]
    assert imported == [("REDSHIFT_DATA_SHARE", True)], (
        f"the revision holds (asset type, is the authorized share) {imported!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
