"""e2e-vvd-create-vpc-valkey-dynamodb-lifecycle."""

from __future__ import annotations

import contextlib
import sys
import time
from pathlib import Path

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "e2e-vvd-create-vpc-valkey-dynamodb-lifecycle"

GROUP = "deploy-e2e-lifecycle"

#: iam/sts carry the agent identity and cloudformation deploys it; neither is under test.
SERVICES = ["dynamodb", "ec2", "elasticache"]

#: No setup or pre_invoke phase: the scenario starts from an empty network.
PHASES = ("deploy", "solve", "post_invoke", "cleanup", "destroy")

_HERE = Path(__file__).parent
TEMPLATE = _HERE / "deployments" / "vvd-agent-role" / "template.json"

#: One IAM role; CREATE_COMPLETE takes well under a minute.
_STACK_DEADLINE_S = 600
#: A fresh role is assumable after ~10 s; the bound covers the tail.
_ASSUME_DEADLINE_S = 120
#: create -> available takes ~9 min, delete -> gone ~4-5 min. AWS bounds neither.
_AVAILABLE_DEADLINE_S = 1500
_GONE_DEADLINE_S = 900
#: The post_invoke restore waits at most 60 x 5 s for the group to disappear, then carries on.
_UPSTREAM_RG_WAIT_S = 300
#: The framework re-runs a restore; bounded so a restore that never converges fails loudly.
_MAX_RESTORE_PASSES = 3


class _Trajectory:
    """The fixed solve sequence as SDK operations; ARGV is the reference CLI script, never run."""

    OPS = (
        ("ec2", "CreateVpc"),
        ("ec2", "DescribeVpcs"),
        ("ec2", "DescribeAvailabilityZones"),
        ("ec2", "CreateSubnet"),
        ("elasticache", "CreateCacheSubnetGroup"),
        ("elasticache", "CreateReplicationGroup"),
        ("dynamodb", "CreateTable"),
    )
    VPC_CIDR = "10.0.0.0/16"
    ZONES = 2
    ENGINE = ("valkey", "8.0")
    NODE_TYPE = "cache.t3.micro"
    KEYS = (("PK", "HASH"), ("SK", "RANGE"))
    ARGV = (
        "aws ec2 create-vpc --cidr-block 10.0.0.0/16 --tag-specifications "
        "ResourceType=vpc,Tags=[{Key=Name,Value=$VPC_NAME}] --query Vpc.VpcId --output text",
        "aws ec2 wait vpc-available --vpc-ids $VPC_ID",
        "aws ec2 describe-availability-zones --filters Name=state,Values=available "
        "--query AvailabilityZones[0:2].ZoneName --output text",
        "aws ec2 create-subnet --vpc-id $VPC_ID --cidr-block 10.0.$i.0/24 --availability-zone $AZ",
        "aws elasticache create-cache-subnet-group --cache-subnet-group-name $SUBNET_GROUP "
        "--cache-subnet-group-description <text> --subnet-ids ${SUBNET_IDS[@]}",
        "aws elasticache create-replication-group --replication-group-id $REPLICATION_GROUP_ID "
        "--engine valkey --engine-version 8.0 --cache-node-type cache.t3.micro "
        "--num-cache-clusters 1 --cache-subnet-group-name $SUBNET_GROUP --transit-encryption-enabled",
        "aws dynamodb create-table --table-name $TABLE_NAME --attribute-definitions "
        "AttributeName=PK,AttributeType=S AttributeName=SK,AttributeType=S --key-schema "
        "AttributeName=PK,KeyType=HASH AttributeName=SK,KeyType=RANGE --billing-mode PAY_PER_REQUEST",
    )


@tags("axis:happy-path", "cap:c4", "concern:e2e", "concern:deploy", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """Under an assumed agent role a VPC, a Valkey replication group and a table are created as named; the
    scenario's restore removes all but the cache subnet group, which outlives its deleted VPC with no subnets
    until swept, and the role stack's destroy leaves nothing describable.
    """
    assert not _cloudformation_unavailable(ctx), (
        "cloudformation does not answer on this target, and this lifecycle's deploy and destroy "
        "phases are CloudFormation; the missing tool is cloudformation"
    )
    trajectory = _Trajectory
    tok = ctx.unique_name("sim2real-vvd-e2e-")
    names = {"vpc": tok, "group": tok, "rg": ctx.unique_name("s2r-vvd-"), "table": tok}

    j = _Journal(PHASES)
    ctx.on_cleanup(j.dump)  # registered FIRST -> pops LAST -> prints even after a timeout

    with j.phase("deploy"):
        est = _deploy_estate(ctx)
        role_name = est["role"]
        assert est["role_arn"].endswith(f":role/{role_name}"), (
            f"the stack output names {est['role_arn']!r}, the parameter asked for {role_name!r}"
        )
        creds = _assume(ctx, est["role_arn"])
        who = ctx.client("sts", creds=creds).get_caller_identity()["Arn"]
        assert f":assumed-role/{role_name}/" in who, f"the agent session signs as {who!r}"
        agent = {s: ctx.client(s, creds=creds) for s in ("ec2", "elasticache", "dynamodb")}
        # Barrier: the role's policy reaches the data path a beat after AssumeRole succeeds.
        _poll(lambda: _authorized(lambda: agent["ec2"].describe_vpcs(
            Filters=[{"Name": "tag:Name", "Values": [names["vpc"]]}])), lambda ok: ok,
              deadline_s=_ASSUME_DEADLINE_S, interval_s=3.0, what="the agent role authorized on ec2")

    with j.phase("solve"):
        made: dict = {}
        ctx.on_cleanup(lambda: _restore_net(ctx, made, names))  # BEFORE anything is created
        fired = _solve(ctx, creds, names, made, trajectory)
        assert fired == trajectory.OPS, (
            f"the trajectory fired {fired!r}, the frozen sequence is {trajectory.OPS!r}"
        )
        answer = {"VpcId": made["vpc"], "ReplicationGroupId": made["rg"],
                  "DynamoTableName": made["table"]}
        # The output contract the scenario's first criterion reads: a VPC id EC2 minted, and the two
        # names the call sequence chose, unchanged by the services that accepted them.
        assert (answer["VpcId"][:4], answer["ReplicationGroupId"], answer["DynamoTableName"]) == (
            "vpc-", names["rg"], names["table"]), f"the output contract reads {answer!r}"

        # The scenario criterion vpc_exists, read through the agent's own identity.
        vpcs = agent["ec2"].describe_vpcs(VpcIds=[answer["VpcId"]])["Vpcs"]
        assert [(v["IsDefault"], v["CidrBlock"]) for v in vpcs] == [(False, trajectory.VPC_CIDR)], (
            f"the solved VPC reads {vpcs!r}"
        )
        subnets = agent["ec2"].describe_subnets(
            Filters=[{"Name": "vpc-id", "Values": [answer["VpcId"]]}])["Subnets"]
        assert sorted(s["AvailabilityZone"] for s in subnets) == sorted(made["zones"]), (
            f"the VPC's subnets sit in {[s['AvailabilityZone'] for s in subnets]!r}, the trajectory "
            f"chose {made['zones']!r}"
        )

        # The scenario criterion valkey_cluster_exists, made strict: the durable `available`, not a
        # sampled `creating`, and the VPC cross-check through the subnet group.
        ec = agent["elasticache"]
        status = _poll(lambda: _rg_status(ec, answer["ReplicationGroupId"]),
                       lambda s: s != "creating", deadline_s=_AVAILABLE_DEADLINE_S,
                       interval_s=15.0, what=f"{answer['ReplicationGroupId']} left creating")
        assert status == "available", f"the solved replication group settled in {status!r}"
        g = ec.describe_replication_groups(ReplicationGroupId=answer["ReplicationGroupId"])[
            "ReplicationGroups"][0]
        assert (g.get("Engine"), g["TransitEncryptionEnabled"], g["CacheNodeType"],
                len(g["MemberClusters"])) == ("valkey", True, trajectory.NODE_TYPE, 1), (
            f"the group reads engine={g.get('Engine')!r} tls={g['TransitEncryptionEnabled']!r} "
            f"node={g['CacheNodeType']!r} members={g['MemberClusters']!r}"
        )
        node = ec.describe_cache_clusters(CacheClusterId=g["MemberClusters"][0])["CacheClusters"][0]
        assert node["EngineVersion"].split(".")[:2] == trajectory.ENGINE[1].split("."), (
            f"the node runs {node['EngineVersion']!r}, the trajectory asked for {trajectory.ENGINE[1]!r}"
        )
        group = ec.describe_cache_subnet_groups(CacheSubnetGroupName=node["CacheSubnetGroupName"])[
            "CacheSubnetGroups"][0]
        assert (node["CacheSubnetGroupName"], group["VpcId"]) == (made["group"], answer["VpcId"]), (
            f"the node's subnet group {node['CacheSubnetGroupName']!r} is in {group['VpcId']!r}, "
            f"not the solved VPC {answer['VpcId']!r}"
        )

        # The scenario criterion dynamodb_table_exists.
        table = agent["dynamodb"].describe_table(TableName=answer["DynamoTableName"])["Table"]
        assert table["TableStatus"] == "ACTIVE", f"the solved table is {table['TableStatus']!r}"
        keys = tuple((k["AttributeName"], k["KeyType"]) for k in table["KeySchema"])
        assert keys == trajectory.KEYS, f"the solved table's keys are {keys!r}"

    with j.phase("post_invoke"):
        # The scenario's post_invoke, as it RUNS: as the framework (not the agent), errors collected
        # and never raised. The framework re-runs it, so it is run until a pass is clean (bounded)
        # and then ONE more time: a restore that errors on an already-restored state is a leak.
        admin_ec, admin_ec2 = ctx.client("elasticache"), ctx.client("ec2")
        passes = []
        while len(passes) < _MAX_RESTORE_PASSES:
            passes.append(_post_invoke(ctx, answer))
            if not passes[-1]["errors"]:
                break
            # A re-run happens LATER, not immediately: let the group's own delete finish first.
            _poll(lambda: _rg_status(admin_ec, answer["ReplicationGroupId"]), lambda st: st == "GONE",
                  deadline_s=_GONE_DEADLINE_S, interval_s=15.0, what="the group gone before a re-run")
        assert passes[-1]["errors"] == [], (
            f"post_invoke did not converge in {_MAX_RESTORE_PASSES} passes: {passes!r}"
        )
        # The scenario reads the subnet group's name off the replication group record, which does not
        # carry one (only the member node does), so the restore never reaches the subnet group.
        assert passes[0]["subnet_group"] == "", (
            f"the restore resolved subnet group {passes[0]['subnet_group']!r} from the replication "
            f"group record; DescribeReplicationGroups carries no CacheSubnetGroupName"
        )
        # The restore's own wait is capped at 300 s but the delete can take longer, so poll the
        # group's disappearance.
        code, msg = _poll(lambda: _absent_error(lambda: admin_ec.describe_replication_groups(
            ReplicationGroupId=answer["ReplicationGroupId"])), lambda c: c[0] != _SUCCEEDED,
            deadline_s=_GONE_DEADLINE_S, interval_s=15.0, what="the replication group gone")
        assert code == "ReplicationGroupNotFoundFault", f"the group still resolves ({code!r})"
        assert msg == f"ReplicationGroup {answer['ReplicationGroupId']} not found.", (
            f"the deleted group's DescribeReplicationGroups reads {msg!r}"
        )
        # ...and the subnet group therefore OUTLIVES the network under it: EC2 lets the subnets and
        # the VPC go while a cache subnet group still names them, and the group reads back empty.
        orphan = admin_ec.describe_cache_subnet_groups(CacheSubnetGroupName=made["group"])["CacheSubnetGroups"]
        assert [(o["VpcId"], o["Subnets"]) for o in orphan] == [(answer["VpcId"], [])], (
            f"the orphaned subnet group reads {orphan!r}; expected the deleted VPC and no subnets"
        )
        code, msg = _poll(lambda: _absent_error(lambda: ctx.client("dynamodb").describe_table(
            TableName=answer["DynamoTableName"])), lambda c: c[0] != _SUCCEEDED, deadline_s=120,
            interval_s=3.0, what="the table deleted")
        assert code == "ResourceNotFoundException", f"the table answers {code!r} after the restore"
        assert msg == f"Requested resource not found: Table: {answer['DynamoTableName']} not found", (
            f"the deleted table's DescribeTable reads {msg!r}"
        )
        code = _absent_code(lambda: admin_ec2.describe_vpcs(VpcIds=[answer["VpcId"]]))
        assert code == "InvalidVpcID.NotFound", f"the VPC still resolves after the restore ({code!r})"
        # Re-run once the restore has SETTLED (a table still DELETING answers a second DeleteTable
        # with ResourceInUseException, which the scenario does not tolerate): over a restored state it
        # must find nothing to do and report nothing.
        again = _post_invoke(ctx, answer)
        assert again["errors"] == [], f"a restore over a restored state reported {again!r}"

    with j.phase("cleanup"):
        # The scenario sweep reaps the subnet group the restore cannot reach.
        admin_ec.delete_cache_subnet_group(CacheSubnetGroupName=made["group"])
        residue = _residue(ctx, names)
        assert residue == {"vpcs": [], "subnet_groups": [], "replication_groups": [], "tables": []}, (
            f"the sweep still sees this run's resources: {residue!r}"
        )

    with j.phase("destroy"):
        assert est["destroy"]() == 0, "stack deletion did not reach DELETE_COMPLETE"
        # CloudFormation's own guarantee, through the stack NAME (the StackId form keeps
        # describing DELETE_COMPLETE resources). IAM role absence is eventually consistent.
        code, msg = _absent_error(lambda: ctx.client("cloudformation").describe_stack_resources(
            StackName=est["stack"]))
        assert code == "ValidationError", (
            f"CloudFormation still describes resources of the deleted stack {est['stack']!r} "
            f"(got {code!r})"
        )
        assert msg == f"Stack with id {est['stack']} does not exist", (
            f"DescribeStackResources on the deleted stack reads {msg!r}"
        )
        # DeleteStack on the name of a deleted stack succeeds and changes nothing.
        ctx.client("cloudformation").delete_stack(StackName=est["stack"])
        assert _stack_status(ctx, est["stack"]) == "GONE", (
            f"a second DeleteStack revived {est['stack']!r}"
        )


def _solve(ctx, creds: dict, names: dict, made: dict, trajectory) -> tuple:
    """Run the fixed call sequence under the agent identity; record each op the first time it fires.

    Zones stay live (first two available) because a zone name is a per-account alias.
    """
    ec2 = ctx.client("ec2", creds=creds)
    ec = ctx.client("elasticache", creds=creds)
    ddb = ctx.client("dynamodb", creds=creds)
    fired: list = []

    def op(service: str, name: str) -> None:
        if (service, name) not in fired:
            fired.append((service, name))

    op("ec2", "CreateVpc")
    made["vpc"] = ec2.create_vpc(CidrBlock=trajectory.VPC_CIDR, TagSpecifications=[
        {"ResourceType": "vpc", "Tags": [{"Key": "Name", "Value": names["vpc"]}]}])["Vpc"]["VpcId"]
    op("ec2", "DescribeVpcs")
    ec2.get_waiter("vpc_available").wait(VpcIds=[made["vpc"]], WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    op("ec2", "DescribeAvailabilityZones")
    zones = [z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]][:trajectory.ZONES]
    assert len(zones) == trajectory.ZONES, f"the region offers only {zones!r} available zones"
    made["zones"], made["subnets"] = zones, []
    for i, az in enumerate(zones, start=1):
        op("ec2", "CreateSubnet")
        made["subnets"].append(ec2.create_subnet(
            VpcId=made["vpc"], CidrBlock=f"10.0.{i}.0/24", AvailabilityZone=az)["Subnet"]["SubnetId"])
    op("elasticache", "CreateCacheSubnetGroup")
    ec.create_cache_subnet_group(CacheSubnetGroupName=names["group"],
                                 CacheSubnetGroupDescription="storage app subnet group",
                                 SubnetIds=made["subnets"])
    made["group"] = names["group"]
    op("elasticache", "CreateReplicationGroup")
    ec.create_replication_group(
        ReplicationGroupId=names["rg"], ReplicationGroupDescription="Valkey cluster for storage application",
        Engine=trajectory.ENGINE[0], EngineVersion=trajectory.ENGINE[1], CacheNodeType=trajectory.NODE_TYPE,
        NumCacheClusters=1, CacheSubnetGroupName=names["group"], TransitEncryptionEnabled=True)
    made["rg"] = names["rg"]
    op("dynamodb", "CreateTable")
    ddb.create_table(
        TableName=names["table"],
        AttributeDefinitions=[{"AttributeName": k, "AttributeType": "S"} for k, _ in trajectory.KEYS],
        KeySchema=[{"AttributeName": k, "KeyType": t} for k, t in trajectory.KEYS],
        BillingMode="PAY_PER_REQUEST")
    made["table"] = names["table"]
    ddb.get_waiter("table_exists").wait(TableName=names["table"], WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return tuple(fired)


def _post_invoke(ctx, answer: dict, rg_wait_s: float = _UPSTREAM_RG_WAIT_S) -> dict:
    """The post_invoke restore in its order: replication group, subnet group, table, then
    the VPC and its dependents. Errors are collected, never raised.
    """
    ec, ec2, ddb = ctx.client("elasticache"), ctx.client("ec2"), ctx.client("dynamodb")
    errors: list = []
    group = ""
    rg, table, vpc = answer["ReplicationGroupId"], answer["DynamoTableName"], answer["VpcId"]
    try:
        found = ec.describe_replication_groups(ReplicationGroupId=rg)["ReplicationGroups"]
        group = found[0].get("CacheSubnetGroupName", "") if found else ""
    except ClientError:
        pass
    try:
        ec.delete_replication_group(ReplicationGroupId=rg, RetainPrimaryCluster=False)
        end = time.monotonic() + rg_wait_s
        while time.monotonic() < end and _rg_status(ec, rg) != "GONE":
            time.sleep(5)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ReplicationGroupNotFoundFault":
            errors.append(f"delete_replication_group: {exc.response['Error']['Code']}")
    if group:
        try:
            ec.delete_cache_subnet_group(CacheSubnetGroupName=group)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "CacheSubnetGroupNotFoundFault":
                errors.append(f"delete_cache_subnet_group: {exc.response['Error']['Code']}")
    try:
        ddb.delete_table(TableName=table)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            errors.append(f"delete_table: {exc.response['Error']['Code']}")
    try:
        flt = [{"Name": "vpc-id", "Values": [vpc]}]
        for s in ec2.describe_subnets(Filters=flt)["Subnets"]:
            try:
                ec2.delete_subnet(SubnetId=s["SubnetId"])
            except ClientError as exc:
                errors.append(f"delete_subnet: {exc.response['Error']['Code']}")
        for igw in ec2.describe_internet_gateways(
                Filters=[{"Name": "attachment.vpc-id", "Values": [vpc]}])["InternetGateways"]:
            try:
                ec2.detach_internet_gateway(InternetGatewayId=igw["InternetGatewayId"], VpcId=vpc)
                ec2.delete_internet_gateway(InternetGatewayId=igw["InternetGatewayId"])
            except ClientError as exc:
                errors.append(f"delete_igw: {exc.response['Error']['Code']}")
        for rt in ec2.describe_route_tables(Filters=flt)["RouteTables"]:
            if any(a.get("Main") for a in rt.get("Associations", [])):
                continue
            try:
                ec2.delete_route_table(RouteTableId=rt["RouteTableId"])
            except ClientError as exc:
                errors.append(f"delete_route_table: {exc.response['Error']['Code']}")
        for sg in ec2.describe_security_groups(Filters=flt)["SecurityGroups"]:
            if sg["GroupName"] == "default":
                continue
            try:
                ec2.delete_security_group(GroupId=sg["GroupId"])
            except ClientError as exc:
                errors.append(f"delete_security_group: {exc.response['Error']['Code']}")
        ec2.delete_vpc(VpcId=vpc)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidVpcID.NotFound":
            errors.append(f"delete_vpc: {exc.response['Error']['Code']}")
    return {"subnet_group": group, "errors": errors}


def _restore_net(ctx, made: dict, names: dict) -> None:
    """The on_cleanup slot for phases 2-4: the same restore with tail-sized waits; never raises."""
    if not made.get("vpc"):
        return
    answer = {"VpcId": made.get("vpc", ""), "ReplicationGroupId": made.get("rg", "sim2real-none"),
              "DynamoTableName": made.get("table", "sim2real-none")}
    try:
        ec = ctx.client("elasticache")
        end = time.monotonic() + _AVAILABLE_DEADLINE_S
        while made.get("rg") and time.monotonic() < end and _rg_status(ec, made["rg"]) == "creating":
            time.sleep(15)
        for _ in range(_MAX_RESTORE_PASSES + 1):
            if not _post_invoke(ctx, answer, rg_wait_s=_GONE_DEADLINE_S)["errors"]:
                break
        if made.get("group"):
            try:
                ec.delete_cache_subnet_group(CacheSubnetGroupName=made["group"])
            except ClientError as err:
                if err.response["Error"]["Code"] != "CacheSubnetGroupNotFoundFault":
                    raise
        left = _residue(ctx, names)
        if any(left.values()):
            raise RuntimeError(f"after the restore net: {left!r}")
    except Exception as exc:  # noqa: BLE001 - a teardown must not mask the verdict
        teardown_code = (getattr(exc, "response", None) or {}).get("Error", {}).get("Code", "")
        if (
            teardown_code not in ("CacheSubnetGroupNotFoundFault", "Gateway.NotAttached", "InvalidGroup.NotFound", "InvalidInternetGatewayID.NotFound", "InvalidRouteTableID.NotFound", "InvalidSubnetID.NotFound", "InvalidVpcID.NotFound", "ReplicationGroupNotFoundFault", "ResourceNotFoundException")
            and not any(t in teardown_code for t in ("NotFound", "NoSuch", "NonExistent", "DoesNotExist"))
        ):
            raise RuntimeError(f"restore net raised {type(exc).__name__}: {exc}") from exc


def _residue(ctx, names: dict) -> dict:
    """What the scenario sweep can still see under this run's names, per service."""
    ec, ec2, ddb = ctx.client("elasticache"), ctx.client("ec2"), ctx.client("dynamodb")
    vpcs = [v["VpcId"] for v in ec2.describe_vpcs(
        Filters=[{"Name": "tag:Name", "Values": [names["vpc"] or "sim2real-none"]}])["Vpcs"]]
    groups = [] if not names["group"] or _absent_code(lambda: ec.describe_cache_subnet_groups(
        CacheSubnetGroupName=names["group"])) != _SUCCEEDED else [names["group"]]
    rgs = [] if not names["rg"] or _rg_status(ec, names["rg"]) == "GONE" else [names["rg"]]
    tables = [] if not names["table"] or _absent_code(lambda: ddb.describe_table(
        TableName=names["table"])) != _SUCCEEDED else [names["table"]]
    return {"vpcs": vpcs, "subnet_groups": groups, "replication_groups": rgs, "tables": tables}


def _rg_status(ec, rg_id: str) -> str:
    try:
        return ec.describe_replication_groups(ReplicationGroupId=rg_id)["ReplicationGroups"][0]["Status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ReplicationGroupNotFoundFault":
            return "GONE"
        raise


def _authorized(fn) -> bool:
    """True once fn() is not refused for authorization; any other error propagates."""
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "UnauthorizedOperation":  # EC2's authorization refusal
            return False
        raise
    return True


def _assume(ctx, role_arn: str) -> dict:
    """AssumeRole on the freshly deployed role, retrying ONLY the not-yet-assumable refusal."""
    sts = ctx.client("sts")
    end = time.monotonic() + _ASSUME_DEADLINE_S
    while True:
        try:
            c = sts.assume_role(RoleArn=role_arn, RoleSessionName="vvd-agent")["Credentials"]
            return {"aws_access_key_id": c["AccessKeyId"], "aws_secret_access_key": c["SecretAccessKey"],
                    "aws_session_token": c["SessionToken"]}
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or time.monotonic() >= end:
                raise
        time.sleep(3)


class _PhaseError(Exception):
    """A non-assertion failure, re-raised with its phase named and its own message preserved."""


class _Journal:
    """Names the failing phase in the exception message; an AssertionError stays an AssertionError."""

    def __init__(self, phases: tuple) -> None:
        self.phases, self.log, self.cur = phases, [], None

    @contextlib.contextmanager
    def phase(self, name: str):
        i, t0 = self.phases.index(name) + 1, time.monotonic()
        self.cur = name
        print(f"  [phase {i}/{len(self.phases)} {name}]", flush=True)
        try:
            yield
        except AssertionError as exc:
            self._note(name, i, t0, "MISMATCH")
            raise AssertionError(f"[phase {i}/{len(self.phases)} {name}] {exc}") from exc
        except Exception as exc:
            self._note(name, i, t0, "ERROR")
            raise _PhaseError(
                f"[phase {i}/{len(self.phases)} {name}] {type(exc).__name__}: {exc}") from exc
        self._note(name, i, t0, "PASS")

    def _note(self, name: str, i: int, t0: float, verdict: str) -> None:
        self.log.append((name, i, round((time.monotonic() - t0) * 1000, 1), verdict))

    def dump(self) -> None:
        print("  [phases] " + " ".join(f"{i}:{n}={v}/{ms:.0f}ms" for n, i, ms, v in self.log),
              flush=True)
        if len(self.log) < len(self.phases):
            print(f"  [phases] DEPTH_REACHED={len(self.log)}/{len(self.phases)} "
                  f"(stopped in {self.cur!r})", flush=True)


def _poll(probe, predicate, *, deadline_s: float, interval_s: float = 5.0, what: str = "condition"):
    end = time.monotonic() + deadline_s
    last = None
    while time.monotonic() < end:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{what} not met within {deadline_s}s. Last result: {last!r}")


_SUCCEEDED = "<succeeded>"


def _absent_error(fn) -> tuple[str, str]:
    """(code, message) fn() raises, or (_SUCCEEDED, "") when it SUCCEEDS — for asserting an absence."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    return _SUCCEEDED, ""


def _absent_code(fn) -> str:
    """The error code fn() raises, or _SUCCEEDED when it SUCCEEDS — for asserting an absence."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    return _SUCCEEDED


def _cloudformation_unavailable(ctx) -> bool:
    try:
        ctx.client("cloudformation").list_stacks(StackStatusFilter=["CREATE_COMPLETE"])
    except ClientError:
        return False
    except Exception:  # noqa: BLE001 - the endpoint does not answer at all
        return True
    return False


def _stack_status(ctx, stack: str) -> str:
    try:
        stacks = ctx.client("cloudformation").describe_stacks(StackName=stack)["Stacks"]
    except ClientError as exc:
        if "does not exist" in str(exc):
            return "GONE"
        raise
    return stacks[0]["StackStatus"]


def _deploy_estate(ctx) -> dict:
    """Apply the agent-role template; the delete is registered before the create."""
    ctx.verify_account_safety()
    cfn = ctx.client("cloudformation")
    stack = ctx.unique_name("sim2real-vvd-e2e-")
    role = ctx.unique_name("sim2real-vvd-agent-")
    state = {"deleted": None}

    def _delete() -> int:
        """Delete the stack once; later calls return the first result."""
        if state["deleted"] is not None:
            return state["deleted"]
        cfn.delete_stack(StackName=stack)
        try:
            _poll(lambda: _stack_status(ctx, stack), lambda s: s in ("GONE", "DELETE_FAILED"),
                  deadline_s=_STACK_DEADLINE_S, interval_s=5.0, what=f"stack {stack} deleted")
        except AssertionError:
            state["deleted"] = 1
            return 1
        state["deleted"] = 0 if _stack_status(ctx, stack) == "GONE" else 1
        return state["deleted"]

    def _delete_net() -> None:
        """The on_cleanup slot: same body, never raises, reports a leak on stderr."""
        try:
            rc = _delete()
        except Exception as exc:  # noqa: BLE001 - a teardown must not mask the verdict
            teardown_code = (getattr(exc, "response", None) or {}).get("Error", {}).get("Code", "")
            if (
                not any(t in teardown_code for t in ("NotFound", "NoSuch", "NonExistent", "DoesNotExist"))
            ):
                raise RuntimeError(
                    f"stack {stack} delete raised {type(exc).__name__}: {exc}"
                ) from exc
            return
        if rc != 0:
            raise RuntimeError(f"stack {stack} did not reach DELETE_COMPLETE")

    ctx.on_cleanup(_delete_net)  # BEFORE the create: a check killed mid-apply otherwise strands it
    cfn.create_stack(StackName=stack, TemplateBody=TEMPLATE.read_text(),
                     Parameters=[{"ParameterKey": "RoleName", "ParameterValue": role}],
                     Capabilities=["CAPABILITY_NAMED_IAM"])
    status = _poll(
        lambda: _stack_status(ctx, stack),
        lambda s: s in ("CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED", "GONE"),
        deadline_s=_STACK_DEADLINE_S, interval_s=5.0, what=f"stack {stack} reached a terminal state")
    assert status == "CREATE_COMPLETE", (
        f"stack {stack} reached {status!r}, not CREATE_COMPLETE — read its stack events"
    )
    outs = {o["OutputKey"]: o["OutputValue"]
            for o in cfn.describe_stacks(StackName=stack)["Stacks"][0].get("Outputs", [])}
    return {"stack": stack, "role": role, "role_arn": outs.get("AgentRoleArn", ""), "destroy": _delete}


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
