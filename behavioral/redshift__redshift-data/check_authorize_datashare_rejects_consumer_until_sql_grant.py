"""authorize-datashare-rejects-consumer-until-sql-grant."""

from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "authorize-datashare-rejects-consumer-until-sql-grant"
GROUP = "datasharing"
SERVICES = ["redshift", "redshift-data"]

_NODE = "ra3.large"
_ADMIN = "shareowner"
_DB = "dev"
_SHARE = "consumerforms"
_STATEMENT_ENDS = ("FINISHED", "FAILED", "ABORTED")
_NOT_AVAILABLE = "The data share isn't available because it doesn't exist."
_BAD_CONSUMER = "The consumer identifier isn't valid."
_UUID = "[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the named not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _network_delete(delete, label: str):
    """Delete a subnet or VPC, waiting out the interface a deleted cluster releases late."""

    def run_delete() -> None:
        for attempt in range(10):
            try:
                delete()
                return
            except ClientError as exc:
                code = exc.response["Error"]["Code"]
                if code.endswith(".NotFound"):
                    return
                if code != "DependencyViolation" or attempt == 9:
                    raise
            time.sleep(min(2**attempt, 60))
        raise AssertionError(f"the {label} kept its dependencies through every delete attempt")

    return run_delete


def _refused(fn) -> tuple[str, str]:
    """``(code, message)`` of the refusal ``fn`` raises; a success raises, naming what returned."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(
        f"expected a refusal, but the call succeeded with associations "
        f"{[a.get('Status') for a in result.get('DataShareAssociations', [])]!r}"
    )


def _sql(data, cluster: str, sql: str, budget_s: float = 300.0) -> dict:
    """Run one statement through the Data API; return its terminal description."""
    sid = data.execute_statement(
        ClusterIdentifier=cluster, Database=_DB, DbUser=_ADMIN, Sql=sql
    )["Id"]
    deadline = time.monotonic() + budget_s
    while True:
        desc = data.describe_statement(Id=sid)
        if desc["Status"] in _STATEMENT_ENDS:
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"statement still {desc['Status']!r} after {budget_s:.0f}s")
        time.sleep(2)


def _association(rs, share_arn: str, consumer: str, budget_s: float = 120.0) -> dict:
    """Poll DescribeDataShares until the share lists an association for ``consumer``."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            shares = rs.describe_data_shares(DataShareArn=share_arn)["DataShares"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidDataShareFault":
                raise
            shares = []
        for share in shares:
            for assoc in share.get("DataShareAssociations", []):
                if assoc["ConsumerIdentifier"] == consumer:
                    return assoc
        if time.monotonic() > deadline:
            raise AssertionError(
                f"no association for the granted consumer appeared in {budget_s:.0f}s; "
                f"{len(shares)} share(s) listed"
            )
        time.sleep(2)


def _producer_status(rs, producer_arn: str, share_arn: str, consumer: str) -> str:
    """The consumer's status on the share, read through DescribeDataSharesForProducer."""
    statuses = [
        assoc["Status"]
        for page in rs.get_paginator("describe_data_shares_for_producer").paginate(
            ProducerArn=producer_arn
        )
        for share in page["DataShares"]
        if share["DataShareArn"] == share_arn
        for assoc in share.get("DataShareAssociations", [])
        if assoc["ConsumerIdentifier"] == consumer
    ]
    assert len(statuses) == 1, f"producer read lists {len(statuses)} association(s), expected 1"
    return statuses[0]


def _cluster_status(rs, cluster: str) -> str:
    try:
        return rs.describe_clusters(ClusterIdentifier=cluster)["Clusters"][0]["ClusterStatus"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ClusterNotFound":
            raise
        return "gone"


def _until_cluster(rs, cluster: str, want: str, budget_s: float = 1500.0) -> None:
    """Poll the cluster until its status is ``want``, backing off from 2 s."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        status = _cluster_status(rs, cluster)
        if status == want:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"cluster still {status!r}, not {want!r}, after {budget_s:.0f}s")
        time.sleep(pause)
        pause = min(pause * 2, 30.0)


def _delete_cluster(rs, cluster: str) -> None:
    try:
        rs.delete_cluster(ClusterIdentifier=cluster, SkipFinalClusterSnapshot=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ClusterNotFound":
            raise
    _until_cluster(rs, cluster, "gone")


def _private_subnet(ctx, ec2, rs, tag: list) -> str:
    """A subnet of the check's own VPC in a zone that offers the node type."""
    offered = {
        az["Name"]
        for opt in rs.describe_orderable_cluster_options(NodeType=_NODE)["OrderableClusterOptions"]
        for az in opt["AvailabilityZones"]
    }
    usable = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}]
        )["AvailabilityZones"]
        if z["ZoneName"] in offered
    )
    assert usable, f"no available zone offers {_NODE}; offered {sorted(offered)!r}"
    vpc = ec2.create_vpc(
        CidrBlock="10.62.0.0/16", TagSpecifications=[{"ResourceType": "vpc", "Tags": tag}]
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_network_delete(lambda v=vpc: ec2.delete_vpc(VpcId=v), "VPC"))
    subnet = ec2.create_subnet(
        VpcId=vpc, CidrBlock="10.62.4.0/24", AvailabilityZone=usable[0],
        TagSpecifications=[{"ResourceType": "subnet", "Tags": tag}],
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(_network_delete(lambda s=subnet: ec2.delete_subnet(SubnetId=s), "subnet"))
    return subnet


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """AuthorizeDataShare refuses a malformed consumer and an account the share was never granted to;
    after a SQL GRANT the same account id, and its Data Catalog form, move from
    PENDING_AUTHORIZATION to AUTHORIZED.

    Reference: https://docs.aws.amazon.com/redshift/latest/dg/writes-authorizing.html
    """
    rs = ctx.client("redshift")
    data = ctx.client("redshift-data")
    ec2 = ctx.client("ec2")
    tag = [{"Key": "sim2real", "Value": CHECK}]
    subnet = _private_subnet(ctx, ec2, rs, tag)

    group = ctx.unique_name("sim2real-xsvc-shgrp-")
    rs.create_cluster_subnet_group(
        ClusterSubnetGroupName=group, Description="sim2real producer subnet group",
        SubnetIds=[subnet], Tags=tag,
    )
    ctx.on_cleanup(
        _teardown(
            lambda g=group: rs.delete_cluster_subnet_group(ClusterSubnetGroupName=g),
            "ClusterSubnetGroupNotFoundFault",
        )
    )
    cluster = ctx.unique_name("sim2real-xsvc-prod-")
    rs.create_cluster(
        ClusterIdentifier=cluster, ClusterType="single-node", NodeType=_NODE,
        MasterUsername=_ADMIN, ManageMasterPassword=True, DBName=_DB,
        ClusterSubnetGroupName=group, PubliclyAccessible=False, Tags=tag,
    )
    ctx.on_cleanup(lambda c=cluster: _delete_cluster(rs, c))
    _until_cluster(rs, cluster, "available")
    producer = rs.describe_clusters(ClusterIdentifier=cluster)["Clusters"][0][
        "ClusterNamespaceArn"
    ]
    shape = rf"arn:aws[a-z-]*:redshift:{re.escape(ctx.region)}:{ctx.account}:namespace:{_UUID}"
    assert re.fullmatch(shape, producer), (
        "the cluster namespace ARN is not arn:<partition>:redshift:<region>:<account>:namespace:<uuid>"
    )
    share_arn = producer.replace(":namespace:", ":datashare:", 1) + f"/{_SHARE}"

    made = _sql(data, cluster, f"CREATE DATASHARE {_SHARE}")
    assert made["Status"] == "FINISHED", f"CREATE DATASHARE ended {made['Status']!r}: {made.get('Error')!r}"

    account = ctx.account
    catalog = f"DataCatalog/{account}"
    for consumer in (account, catalog):
        ctx.on_cleanup(
            _teardown(
                lambda c=consumer: rs.deauthorize_data_share(
                    DataShareArn=share_arn, ConsumerIdentifier=c
                ),
                "InvalidDataShareFault",
            )
        )

    malformed = _refused(
        lambda: rs.authorize_data_share(DataShareArn=share_arn, ConsumerIdentifier="12345")
    )
    assert malformed == ("InvalidParameterValue", _BAD_CONSUMER), (
        f"a five-digit consumer identifier was refused with {malformed!r}"
    )
    ungranted = _refused(
        lambda: rs.authorize_data_share(DataShareArn=share_arn, ConsumerIdentifier=account)
    )
    assert ungranted == ("InvalidDataShareFault", _NOT_AVAILABLE), (
        f"authorizing an account the share was never granted to was refused with {ungranted!r}"
    )

    granted = _sql(data, cluster, f"GRANT USAGE ON DATASHARE {_SHARE} TO ACCOUNT '{account}'")
    assert granted["Status"] == "FINISHED", (
        f"GRANT USAGE TO ACCOUNT ended {granted['Status']!r}: {granted.get('Error')!r}"
    )
    pending = _association(rs, share_arn, account)
    assert pending["Status"] == "PENDING_AUTHORIZATION", (
        f"after the SQL grant, and the earlier refused authorize, the account association is "
        f"{pending['Status']!r}, expected 'PENDING_AUTHORIZATION'"
    )

    done = rs.authorize_data_share(DataShareArn=share_arn, ConsumerIdentifier=account)
    mine = [a for a in done["DataShareAssociations"] if a["ConsumerIdentifier"] == account]
    assert [(a["Status"], a.get("ProducerAllowedWrites")) for a in mine] == [
        ("AUTHORIZED", False)
    ], f"authorize answered {[(a['Status'], a.get('ProducerAllowedWrites')) for a in mine]!r}"
    seen = _producer_status(rs, producer, share_arn, account)
    assert seen == "AUTHORIZED", f"the producer read shows the account as {seen!r}"

    via_catalog = _sql(
        data, cluster,
        f"GRANT USAGE ON DATASHARE {_SHARE} TO ACCOUNT '{account}' VIA DATA CATALOG",
    )
    assert via_catalog["Status"] == "FINISHED", (
        f"GRANT USAGE VIA DATA CATALOG ended {via_catalog['Status']!r}: {via_catalog.get('Error')!r}"
    )
    lf_pending = _association(rs, share_arn, catalog)
    assert lf_pending["Status"] == "PENDING_AUTHORIZATION", (
        f"the Data Catalog consumer is {lf_pending['Status']!r}, expected 'PENDING_AUTHORIZATION'"
    )
    lf_done = rs.authorize_data_share(DataShareArn=share_arn, ConsumerIdentifier=catalog)
    lf_mine = [
        (a["Status"], a.get("ProducerAllowedWrites"))
        for a in lf_done["DataShareAssociations"]
        if a["ConsumerIdentifier"] == catalog
    ]
    assert lf_mine == [("AUTHORIZED", False)], (
        f"authorizing the Data Catalog consumer answered {lf_mine!r}"
    )
    lf_seen = _producer_status(rs, producer, share_arn, catalog)
    assert lf_seen == "AUTHORIZED", f"the producer read shows the Data Catalog consumer as {lf_seen!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
