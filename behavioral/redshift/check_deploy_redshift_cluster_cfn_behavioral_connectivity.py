"""deploy-redshift-cluster-cfn-behavioral-connectivity."""
from __future__ import annotations

import json
import secrets
import string
import time
from typing import Any

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "deploy-redshift-cluster-cfn-behavioral-connectivity"
GROUP = "deploy"
SERVICES = ["redshift"]


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:data-plane", "concern:deploy", "dp:native", "net:private", "plane:data")
def run(ctx) -> None:
    """A CloudFormation-deployed cluster reaches CREATE_COMPLETE and accepts a native SQL connection using
    GetClusterCredentials credentials, so the resource is a real, queryable warehouse.
    """
    import psycopg  # noqa: F401

    cfn = ctx.client("cloudformation")
    redshift = ctx.client("redshift")

    net = ctx.network()
    vpc_id, subnet_id = net.vpc_id, net.private_subnet_ids[0]
    node_type = _pick_single_node_type(redshift)

    stack_name = ctx.unique_name("sim2real-rs-cfn-")
    cluster_id = ctx.unique_name("sim2real-rs-").lower().replace("_", "-")
    master_password = _generate_password()
    master_username = "s2radmin"
    db_name = "dev"

    template = _build_template(node_type, ctx.runner_security_group())
    # Poll and clean up by StackId (the ARN), never by StackName: a template/property rejection with
    # OnFailure="DELETE" can roll back and fully delete the stack before the first status poll runs,
    # and DescribeStacks-by-name raises ValidationError("does not exist") the instant that happens --
    # DescribeStacks-by-StackId keeps resolving through DELETE_COMPLETE, which is what lets a failure
    # be diagnosed instead of racing the rollback.
    stack_id = cfn.create_stack(
        StackName=stack_name,
        TemplateBody=json.dumps(template),
        Parameters=[
            {"ParameterKey": "VpcId", "ParameterValue": vpc_id},
            {"ParameterKey": "SubnetId", "ParameterValue": subnet_id},
            {"ParameterKey": "ClusterIdentifierParam", "ParameterValue": cluster_id},
            {"ParameterKey": "MasterUsernameParam", "ParameterValue": master_username},
            {"ParameterKey": "MasterUserPasswordParam", "ParameterValue": master_password},
            {"ParameterKey": "DBNameParam", "ParameterValue": db_name},
        ],
        OnFailure="DELETE",
    )["StackId"]
    ctx.on_cleanup(lambda: _delete_stack(cfn, stack_id))

    status = _poll_until(
        probe=lambda: cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"],
        predicate=lambda s: s in ("CREATE_COMPLETE", "ROLLBACK_COMPLETE", "CREATE_FAILED", "DELETE_COMPLETE"),
        timeout_s=1200,
        interval_s=20,
    )
    if status != "CREATE_COMPLETE":
        raise AssertionError(
            f"stack did not reach CREATE_COMPLETE: {status} -- {_failure_reasons(cfn, stack_id)}"
        )

    cluster = _poll_until(
        probe=lambda: redshift.describe_clusters(ClusterIdentifier=cluster_id)["Clusters"][0],
        predicate=lambda c: c["ClusterStatus"] == "available" and "Endpoint" in c,
        timeout_s=120,
        interval_s=10,
    )
    endpoint = cluster["Endpoint"]
    endpoint_address_dial, endpoint_port_dial = ctx.endpoint_host(endpoint["Address"], int(endpoint["Port"]))

    creds = redshift.get_cluster_credentials(
        ClusterIdentifier=cluster_id,
        DbUser="s2rquerier",
        DbName=db_name,
        AutoCreate=True,
        DurationSeconds=900,
    )
    assert creds["DbPassword"], f"GetClusterCredentials returned an empty DbPassword: {creds!r}"
    assert creds["DbUser"], f"GetClusterCredentials returned an empty DbUser: {creds!r}"

    _sql_roundtrip_with_retry(endpoint_address_dial, endpoint_port_dial, db_name, creds["DbUser"], creds["DbPassword"])


def _sql_roundtrip_with_retry(
    host: str, port: int, db_name: str, user: str, password: str, *, budget_s: float = 240
) -> None:
    """SELECT 1 + create/insert/select over the real Redshift wire protocol, retrying a connection
    warm-up (DNS/security-group/listener propagation right after CREATE_COMPLETE routinely takes
    longer than one connect attempt) for up to *budget_s*. A row mismatch is NOT retried -- that is
    a served-but-wrong data plane, an immediate fail, never a warm-up symptom.
    """
    import psycopg

    deadline = time.monotonic() + budget_s
    last_exc: Exception | None = None
    while True:
        try:
            conn = psycopg.connect(
                host=host, port=port, dbname=db_name, user=user, password=password,
                sslmode="require", connect_timeout=15,
                cursor_factory=psycopg.ClientCursor,
            )
            break
        except psycopg.OperationalError as exc:
            last_exc = exc
            if time.monotonic() >= deadline:
                raise AssertionError(
                    f"could not connect to {host}:{port} within {budget_s}s: {last_exc!r}"
                ) from last_exc
            time.sleep(2)
    try:
        cur = conn.cursor()
        cur.execute("SELECT 1")
        row = cur.fetchone()
        assert row == (1,), f"expected SELECT 1 to return (1,), got {row!r}"
        cur.execute("CREATE TEMP TABLE sim2real_cfn_check (id INT, val VARCHAR(50))")
        cur.execute("INSERT INTO sim2real_cfn_check VALUES (42, 'behavioral-check')")
        cur.execute("SELECT id, val FROM sim2real_cfn_check")
        row = cur.fetchone()
        assert row == (42, "behavioral-check"), f"expected the inserted row to round-trip, got {row!r}"
        conn.commit()
    finally:
        conn.close()

def _generate_password() -> str:
    alphabet = string.ascii_letters + string.digits
    body = "".join(secrets.choice(alphabet) for _ in range(20))
    return "Aa1" + body


def _pick_single_node_type(redshift: Any) -> str:
    """A single-node NodeType this account/region can actually order today.

    AWS has been retiring the dc2 node family in favour of ra3 account by account and region by
    region -- a hardcoded ``dc2.large`` flakes the instant an account loses that entitlement (this
    one has: CreateCluster rejects it with "Invalid node type"). Read the account's own reported
    orderable options instead of pinning a guess, preferring dc2.large only while it is still on
    that list.
    """
    options = redshift.describe_orderable_cluster_options()["OrderableClusterOptions"]
    single_node = {o["NodeType"] for o in options if o.get("ClusterType") == "single-node"}
    if not single_node:
        raise AssertionError(
            "no single-node orderable cluster options reported for this account/region"
        )
    return "dc2.large" if "dc2.large" in single_node else sorted(single_node)[0]


def _build_template(node_type: str, runner_sg: str) -> dict:
    return {
        "Parameters": {
            "VpcId": {"Type": "AWS::EC2::VPC::Id"},
            "SubnetId": {"Type": "AWS::EC2::Subnet::Id"},
            "ClusterIdentifierParam": {"Type": "String"},
            "MasterUsernameParam": {"Type": "String"},
            "MasterUserPasswordParam": {"Type": "String", "NoEcho": True},
            "DBNameParam": {"Type": "String"},
        },
        "Resources": {
            "ClusterSG": {
                "Type": "AWS::EC2::SecurityGroup",
                "Properties": {
                    "GroupDescription": "sim2real redshift behavioral check ingress",
                    "VpcId": {"Ref": "VpcId"},
                    "SecurityGroupIngress": [
                        {"IpProtocol": "tcp", "FromPort": 5439, "ToPort": 5439,
                         "SourceSecurityGroupId": runner_sg},
                    ],
                    "Tags": [{"Key": "sim2real", "Value": "behavioral-check"}],
                },
            },
            "ClusterSubnetGroup": {
                "Type": "AWS::Redshift::ClusterSubnetGroup",
                "Properties": {
                    "Description": "sim2real behavioral check subnet group",
                    "SubnetIds": [{"Ref": "SubnetId"}],
                    "Tags": [{"Key": "sim2real", "Value": "behavioral-check"}],
                },
            },
            "Cluster": {
                "Type": "AWS::Redshift::Cluster",
                "Properties": {
                    "ClusterIdentifier": {"Ref": "ClusterIdentifierParam"},
                    "ClusterType": "single-node",
                    "NodeType": node_type,
                    "DBName": {"Ref": "DBNameParam"},
                    "MasterUsername": {"Ref": "MasterUsernameParam"},
                    "MasterUserPassword": {"Ref": "MasterUserPasswordParam"},
                    "PubliclyAccessible": False,
                    "ClusterSubnetGroupName": {"Ref": "ClusterSubnetGroup"},
                    "VpcSecurityGroupIds": [{"Fn::GetAtt": ["ClusterSG", "GroupId"]}],
                    "Tags": [{"Key": "sim2real", "Value": "behavioral-check"}],
                },
            },
        },
        "Outputs": {
            "ClusterIdentifier": {"Value": {"Ref": "Cluster"}},
        },
    }


def _failure_reasons(cfn: Any, stack_id: str) -> str:
    """The FAILED resource events for *stack_id*, for a message that names the real cause instead
    of just the terminal status word."""
    try:
        events = cfn.describe_stack_events(StackName=stack_id)["StackEvents"]
    except Exception as exc:  # noqa: BLE001 - a diagnostics call must never mask the real assertion
        return f"(could not fetch stack events: {exc!r})"
    reasons = [
        f"{e.get('LogicalResourceId')}: {e.get('ResourceStatusReason')}"
        for e in events
        if str(e.get("ResourceStatus", "")).endswith("FAILED") and e.get("ResourceStatusReason")
    ]
    return "; ".join(reasons) if reasons else "(no FAILED resource events found)"


def _delete_stack(cfn: Any, stack_id: str) -> None:
    cfn.delete_stack(StackName=stack_id)
    deadline = time.monotonic() + 900
    while time.monotonic() < deadline:
        try:
            stacks = cfn.describe_stacks(StackName=stack_id)["Stacks"]
        except ClientError as exc:
            if not (
                exc.response["Error"]["Code"] == "ValidationError"
                and "does not exist" in exc.response["Error"].get("Message", "")
            ):
                raise
            return
        if not stacks or stacks[0]["StackStatus"] == "DELETE_COMPLETE":
            return
        time.sleep(15)
    raise AssertionError(f"stack {stack_id} did not reach DELETE_COMPLETE within 900s")


def _poll_until(probe, predicate, *, timeout_s: float, interval_s: float):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"condition not met within {timeout_s}s, last value: {last}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
