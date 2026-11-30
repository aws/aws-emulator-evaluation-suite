"""cdk-compute-data-estate-serves-and-destroys."""
from __future__ import annotations

import json
import math
import shutil
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Any

from botocore.exceptions import ClientError
from fidelity_tests_runner import require_tools

from behavioral_harness import tags

CHECK = "cdk-compute-data-estate-serves-and-destroys"
GROUP = "deploy"
SERVICES = ["cloudformation", "cloudfront", "dynamodb", "ec2", "eks", "iam", "kinesis", "lambda",
            "redshift-data", "redshift-serverless", "s3"]

_APP = "cdk_compute_data_estate"
#: The estate's one region, wherever the runner itself is.
# region-pinned: the CDK app deploys every stack to us-east-1, its only region.
_REGION = "us-east-1"
# --ci keeps the CLI off a TTY; --no-notices / --no-version-reporting keep it off the network.
_CDK_FLAGS = ("--ci", "--no-version-reporting", "--no-notices")

_BOOTSTRAP_TIMEOUT_S = 900.0
_DEPLOY_TIMEOUT_S = 4800.0
_DESTROY_TIMEOUT_S = 3600.0
#: The runner's teardown budget for this suite (its eks member's 1800 s) less a margin. Teardown
#: bounds its own waits by it: ctx.time_left() counts down the run's budget, not the teardown's.
_TEARDOWN_S = 1740.0
#: Teardown time held back from the first stack deletes for their retry and the steps after them.
_AFTER_STACKS_S = 420.0
#: Teardown time held back from a stack delete's retry for the steps after it.
_AFTER_RETRY_S = 180.0
_POLL_S = 2.0

#: The stack parts, in the app's order.
_PARTS = ("AppRoles", "CsvCatalog", "SiteCdn", "LogCdn", "InventoryTable", "Validation", "Ipam",
          "IpamExport", "EbsVolume", "EksNetwork", "TransitVpc", "EksAddons", "EksCluster",
          "EksAuto", "Stream", "Warehouse", "WalBucket", "OrdersCsv", "TemplateBucket",
          "TrainingData", "SyncBuckets", "FolderBucket", "Frontend", "Permissions", "CommerceCsv")
#: The stacks whose exports another stack imports; they are deleted after every other stack.
_EXPORTERS = ("Ipam", "EksNetwork")

#: The app's Kubernetes versions: the add-on cluster, the plain cluster, the auto mode cluster.
_EKS_VERSIONS = {"EksAddons": "1.33", "EksCluster": "1.32", "EksAuto": "1.33"}


@tags("axis:happy-path", "cap:c2", "cap:c3", "concern:data-plane", "concern:deploy",
      "concern:e2e", "concern:negative-classes", "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """A twenty-five-stack CDK compute and data estate deploys whole, serves, and destroys whole.

    Its seeded tables, function, stream, warehouse and buckets serve; its clusters, instance,
    volume, IPAM and disabled distributions read back; a key schema and a bucket policy refuse.
    """
    ctx.verify_account_safety()
    require_tools("cdk", "node")

    sts = _client(ctx, "sts").get_caller_identity()
    account = sts["Account"]
    cfn = _client(ctx, "cloudformation")

    qualifier = ctx.unique_name("q")[:10]
    prefix = ctx.unique_name("sim2real-cad-")
    state: dict[str, Any] = {
        "account": account,
        "qualifier": qualifier,
        "toolkit": ctx.unique_name("sim2real-cdktk-"),
        "staging": f"cdk-{qualifier}-assets-{account}-{_REGION}",
        "stacks": {part: f"{prefix}-{part}" for part in _PARTS},
        "resources": {},
        "secrets": set(),
    }
    work = _stage_app(ctx, _APP)
    # Registered before anything exists, so a run that fails anywhere still reaps all of it.
    ctx.on_cleanup(lambda: _teardown(ctx, state))

    context = {
        "account": account, "region": _REGION, "prefix": prefix, "qualifier": qualifier,
        "azs": ",".join(_zones(_client(ctx, "ec2"))),
    }
    stacks = state["stacks"]

    _bootstrap(ctx, state)
    try:
        _cdk(ctx, work, ["deploy", "--all", "--require-approval", "never", "--concurrency", "10",
                         "--tags", f"sim2real={CHECK}"], context, timeout_s=_DEPLOY_TIMEOUT_S)
    finally:
        _record_resources(ctx, state)

    # 1. every stack of the estate is CREATE_COMPLETE.
    outputs: dict[str, dict[str, str]] = {}
    for part, name in stacks.items():
        stack = cfn.describe_stacks(StackName=name)["Stacks"][0]
        assert stack["StackStatus"] == "CREATE_COMPLETE", (
            f"stack {name!r} is {stack['StackStatus']!r}, expected CREATE_COMPLETE"
        )
        outputs[part] = {o["OutputKey"]: o["OutputValue"] for o in stack.get("Outputs", [])}

    # 2. the estate serves and reads back as declared.
    _assert_cross_stack_wiring(ctx, state, outputs)
    _assert_inventory_table(ctx, outputs["InventoryTable"])
    _assert_validation_function(ctx, outputs["Validation"])
    _assert_stream_round_trip(ctx, outputs["Stream"])
    _assert_warehouse_query(ctx, state, outputs["Warehouse"])
    _assert_deployed_objects(ctx, outputs)
    _assert_bucket_policy_refuses_delete(ctx, sts["Arn"], outputs["Permissions"])
    _assert_distributions(ctx, outputs["SiteCdn"], outputs["LogCdn"])
    _assert_clusters(ctx, outputs)
    _assert_network_and_compute(ctx, outputs)
    _assert_access_roles(ctx, prefix)

    # 3. destroy removes every stack and what each owns; the app retains nothing.
    _cdk(ctx, work, ["destroy", "--all", "--force"], context, timeout_s=_DESTROY_TIMEOUT_S)
    for name in stacks.values():
        gone = _error(f"DescribeStacks on destroyed stack {name}",
                      lambda name=name: cfn.describe_stacks(StackName=name))
        assert gone == ("ValidationError", f"Stack with id {name} does not exist"), (
            f"after `cdk destroy --all`, DescribeStacks on {name!r} returned {gone!r}"
        )
    _assert_owned_resources_gone(ctx, outputs)


def _assert_cross_stack_wiring(ctx, state, outputs) -> None:
    """The IPAM re-export and the warehouse's subnets come from the stacks that export them."""
    cfn = _client(ctx, "cloudformation")
    stacks = state["stacks"]
    assert outputs["IpamExport"]["IPAMId"] == outputs["Ipam"]["IPAMId"], (
        f"IpamExport re-exports {outputs['IpamExport']['IPAMId']!r}, the IPAM stack exports "
        f"{outputs['Ipam']['IPAMId']!r}"
    )
    importers = [
        name
        for page in cfn.get_paginator("list_imports").paginate(
            ExportName=f"{stacks['Ipam']}-IPAMId")
        for name in page["Imports"]
    ]
    assert importers == [stacks["IpamExport"]], (
        f"the IPAM id export is imported by {importers!r}, expected only {stacks['IpamExport']!r}"
    )
    workgroup = _client(ctx, "redshift-serverless").get_workgroup(
        workgroupName=outputs["Warehouse"]["RedshiftWorkgroupName"])["workgroup"]
    vpc_subnets = {
        s["SubnetId"]
        for s in _client(ctx, "ec2").describe_subnets(Filters=[
            {"Name": "vpc-id", "Values": [outputs["EksNetwork"]["VpcId"]]}])["Subnets"]
    }
    assert set(workgroup["subnetIds"]) == vpc_subnets and len(vpc_subnets) == 3, (
        f"the workgroup sits in subnets {sorted(workgroup['subnetIds'])!r}, expected the shared "
        f"VPC's three subnets {sorted(vpc_subnets)!r}"
    )
    assert workgroup["publiclyAccessible"] is False and workgroup["baseCapacity"] == 8, (
        f"workgroup publiclyAccessible={workgroup['publiclyAccessible']!r} "
        f"baseCapacity={workgroup['baseCapacity']!r}, expected False and 8"
    )


#: The app's created_by value for a record, by its number modulo 3.
_CREATORS = {0: "terraform", 1: "cloudformation", 2: "manual"}


def _inventory_instance_id(index: int) -> str:
    """The instance id the app's fixed-seed generator gives the `index`-th (1-based) record."""
    seed = 12345
    value = 0.0
    for _ in range(index):
        seed = (seed * 9301 + 49297) % 233280
        value = seed / 233280
    return "i-" + format(math.floor(value * 1000000000000000), "x").rjust(17, "0")


def _assert_inventory_table(ctx, out) -> None:
    """The four batch writes stored 100 records; the sparse GSI indexes only the ec2_* ones."""
    ddb = _client(ctx, "dynamodb")
    table = out["TableName"]
    count = sum(page["Count"] for page in ddb.get_paginator("scan").paginate(
        TableName=table, Select="COUNT", ConsistentRead=True))
    assert count == 100, f"table {table!r} holds {count} records, the app seeds 100"

    records = [out[k] for k in ("FirstRecord", "SecondRecord", "ThirdRecord", "FourthRecord",
                                "FifthRecord", "SixthRecord", "SeventhRecord")]
    # A record is production when its number is a multiple of 3, and only ec2_* records carry
    # the index's sort key.
    expected = sorted(r for r in records if int(r.rsplit("-", 1)[1]) % 3 == 0)
    indexed = [
        item
        for page in ddb.get_paginator("query").paginate(
            TableName=table, IndexName=out["GSIName"],
            KeyConditionExpression="environment = :e",
            ExpressionAttributeValues={":e": {"S": "production"}})
        for item in page["Items"]
    ]
    got = sorted(item["id"]["S"] for item in indexed)
    assert got == expected, (
        f"{out['GSIName']} returns production records {got!r}, expected exactly the ec2_* ones "
        f"{expected!r}"
    )
    assert {item["ec2_instance_type"]["S"] for item in indexed} == {"t3.micro"}, (
        f"the indexed records carry ec2_instance_type "
        f"{sorted({i['ec2_instance_type']['S'] for i in indexed})!r}, expected only 't3.micro'"
    )

    first = ddb.get_item(TableName=table, Key={"id": {"S": records[0]}},
                         ConsistentRead=True).get("Item")
    number = int(records[0].rsplit("-", 1)[1])
    assert first == {
        "id": {"S": records[0]},
        "name": {"S": f"production-server-{number}"},
        "environment": {"S": "production" if number % 3 == 0 else "staging"},
        "created_by": {"S": _CREATORS[number % 3]},
        "ec2_instance_id": {"S": _inventory_instance_id(number)},
        "ec2_instance_type": {"S": ("t3.micro", "t3.small", "t3.medium")[number % 3]},
    }, f"GetItem {records[0]!r} returned {first!r}"
    other = ddb.get_item(TableName=table, Key={"id": {"S": "PROD-SRV-001"}},
                         ConsistentRead=True).get("Item")
    assert other is not None and set(other) == {
        "id", "name", "environment", "created_by", "instance_id", "instance_type",
        "aws_instance_id", "compute_instance_type"}, (
        f"GetItem 'PROD-SRV-001' returned {other!r}, expected the look-alike fields only"
    )


def _assert_validation_function(ctx, out) -> None:
    """The function reads the old table; the new table refuses a key without its sort key."""
    ddb = _client(ctx, "dynamodb")
    lam = _client(ctx, "lambda")
    function = out["ValidationFunctionName"]
    validation_id = ctx.unique_name("val-")
    ddb.put_item(TableName=out["OldTableName"],
                 Item={"id": {"S": validation_id}, "data": {"S": "basic-checks-passed"}})

    def invoke(payload: dict) -> dict:
        result = lam.invoke(FunctionName=function, Payload=json.dumps(payload).encode())
        assert result["StatusCode"] == 200 and "FunctionError" not in result, (
            f"Invoke of {function!r} returned {result['StatusCode']!r} "
            f"FunctionError={result.get('FunctionError')!r}"
        )
        return json.loads(result["Payload"].read())

    found = invoke({"validation_id": validation_id})
    assert found.get("statusCode") == 200 and json.loads(found.get("body", "null")) == {
        "validation_id": validation_id, "basic_data": "basic-checks-passed"}, (
        f"the function answered {found!r} for the record just written to the old table"
    )
    missing = invoke({"validation_id": ctx.unique_name("absent-")})
    assert missing == {"statusCode": 404,
                       "body": json.dumps({"error": "Validation data not found"})}, (
        f"the function answered {missing!r} for an id the old table does not hold"
    )

    # CONTROL: the new table serves the full (id, timestamp) key.
    new_table = out["NewTableName"]
    key = {"id": {"S": validation_id}, "timestamp": {"N": "1700000000"}}
    ddb.put_item(TableName=new_table, Item={**key, "status": {"S": "COMPLIANT"}})
    got = ddb.get_item(TableName=new_table, Key=key, ConsistentRead=True).get("Item")
    assert got == {**key, "status": {"S": "COMPLIANT"}}, (
        f"GetItem on {new_table!r} with its full key returned {got!r}"
    )
    refused = _error("GetItem without the sort key",
                     lambda: ddb.get_item(TableName=new_table, Key={"id": {"S": validation_id}}))
    assert refused == ("ValidationException",
                       "The provided key element does not match the schema"), (
        f"GetItem on {new_table!r} with only the partition key returned {refused!r}"
    )


def _assert_stream_round_trip(ctx, out) -> None:
    """A record put to the on-demand stream reads back from its shard at its sequence number."""
    kinesis = _client(ctx, "kinesis")
    stream = out["KinesisDataStreamName"]
    summary = kinesis.describe_stream_summary(StreamName=stream)["StreamDescriptionSummary"]
    assert summary["StreamModeDetails"]["StreamMode"] == "ON_DEMAND", summary["StreamModeDetails"]
    data = json.dumps({"marker": ctx.unique_name("rec-")}).encode()
    key = ctx.unique_name("pk-")
    put = kinesis.put_record(StreamName=stream, Data=data, PartitionKey=key)
    iterator = kinesis.get_shard_iterator(
        StreamName=stream, ShardId=put["ShardId"], ShardIteratorType="AT_SEQUENCE_NUMBER",
        StartingSequenceNumber=put["SequenceNumber"])["ShardIterator"]

    def read() -> list:
        nonlocal iterator
        page = kinesis.get_records(ShardIterator=iterator)
        iterator = page["NextShardIterator"]
        return page["Records"]

    records = _poll_until(ctx, read, bool, timeout_s=60.0,
                          description=f"the record in {stream}")
    assert records, f"no record read back from shard {put['ShardId']!r} of {stream!r}"
    first = records[0]
    assert (first["SequenceNumber"], first["PartitionKey"], first["Data"]) == (
        put["SequenceNumber"], key, data), (
        f"the first record at the put's sequence number is {first!r}, expected the put record"
    )


def _assert_warehouse_query(ctx, state, out) -> None:
    """The setup custom resource's three rows answer a query through the Data API."""
    namespace = _client(ctx, "redshift-serverless").get_namespace(
        namespaceName=out["RedshiftNamespaceName"])["namespace"]
    secret_arn = namespace.get("adminPasswordSecretArn")
    assert secret_arn, f"namespace {out['RedshiftNamespaceName']!r} has no managed admin secret"
    state["secrets"].add(secret_arn)
    data = _client(ctx, "redshift-data")
    statement = data.execute_statement(
        WorkgroupName=out["RedshiftWorkgroupName"], Database=out["RedshiftDatabaseName"],
        SecretArn=secret_arn,
        Sql="SELECT id, name, category, price FROM test_products ORDER BY id")["Id"]
    described = _poll_until(
        ctx, lambda: data.describe_statement(Id=statement),
        lambda d: d["Status"] in ("FINISHED", "FAILED", "ABORTED"),
        timeout_s=300.0, description=f"statement {statement} to finish")
    assert described["Status"] == "FINISHED", (
        f"the query ended {described['Status']!r}: {described.get('Error')!r}"
    )
    rows = [
        [next(iter(field.values())) for field in record]
        for record in data.get_statement_result(Id=statement)["Records"]
    ]
    assert rows == [[1, "Laptop Computer", "Electronics", "1299.99"],
                    [2, "Office Chair", "Furniture", "249.50"],
                    [3, "Python Book", "Books", "39.99"]], (
        f"test_products holds {rows!r}, expected the three seeded rows"
    )


def _keys(s3, bucket: str, prefix: str = "") -> list[str]:
    """Every current object key in `bucket` under `prefix`, sorted."""
    return sorted(
        obj["Key"]
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=prefix)
        for obj in page.get("Contents", [])
    )


def _body(s3, bucket: str, key: str) -> str:
    return s3.get_object(Bucket=bucket, Key=key)["Body"].read().decode()


def _assert_deployed_objects(ctx, outputs) -> None:
    """The bucket deployments wrote exactly their files, with the generated contents."""
    s3 = _client(ctx, "s3")
    catalog = outputs["CsvCatalog"]["CsvBucketName"]
    expected = sorted([
        "data/raw/sales/Q1/jan_sales_final_v2.csv",
        "data/processed/customers/customer_primary_file.csv",
        "exports/financial_data_export.csv", "temp/inventory/stock_levels.csv",
        "logs/transaction_log.csv", "dept/hr/employees_2023.csv", "dept/it/servers.csv",
        "dept/finance/budgets.csv", "regions/us/sales_us.csv", "regions/eu/sales_eu.csv",
        "regions/asia/sales_asia.csv", "products/category_a/items.csv",
        "products/category_b/items.csv", "products/category_c/items.csv",
        *(f"quarterly/q{q}/summary.csv" for q in range(1, 5)),
        *(f"monthly/{m}/orders.csv" for m in ("jan", "feb", "mar")),
    ])
    got = _keys(s3, catalog)
    assert got == expected, f"bucket {catalog!r} holds {got!r}, expected the five batches' files"
    log = _body(s3, catalog, "logs/transaction_log.csv").split("\n")
    assert (len(log), log[0], log[1], log[50]) == (
        51, "id,transaction_id,amount,date", "1,TXN000001,13,2023-01-01",
        "50,TXN000050,356,2023-01-19"), (
        f"logs/transaction_log.csv has {len(log)} lines starting {log[:2]!r} ending {log[-1:]!r}"
    )

    commerce = outputs["CommerceCsv"]["BucketName"]
    parts = _keys(s3, commerce)
    assert parts == [f"part-{i:05d}.csv" for i in range(5)], f"bucket {commerce!r} holds {parts!r}"
    lines = _body(s3, commerce, "part-00001.csv").split("\n")
    assert (len(lines), lines[1]) == (
        1201, 'MERCHANT_0,CUSTOMER_0,DEAL_001,"Deal Name 1200, Special Offer, Limited Time",'
              'B0000001200,"SKU-200, Premium",12.00,2024-01-01,2024-12-31,ACTIVE'), (
        f"part-00001.csv has {len(lines)} lines and first row {lines[1:2]!r}"
    )

    site = outputs["SiteCdn"]["BucketName"]
    assert _keys(s3, site) == ["index.html", "page1.html", "page2.html"], _keys(s3, site)
    index = _body(s3, site, "index.html")
    assert index == ("<html><body><h1>CloudFront Test Page</h1><p>Version 1.0</p></body></html>"), (
        f"index.html in {site!r} is {index!r}"
    )


def _assert_bucket_policy_refuses_delete(ctx, caller_arn: str, out) -> None:
    """The bucket policy's explicit deny refuses DeleteBucket; the bucket and its files stay."""
    s3 = _client(ctx, "s3")
    bucket = out["BucketName"]
    misspelt = [f"sourc/{folder}/{name}" for folder, names in (
        ("config", ("config.json", "data.csv", "readme.md")),
        ("logs", ("app.log", "error.log", "metrics.json")),
        ("database", ("backup.sql", "schema.xml")),
        ("temp", ("temp.txt", "old_backup.zip")),
        ("archive", ("legacy.dat", "archive.tar"))) for name in names]
    # CONTROL: the same caller lists the bucket.
    before = _keys(s3, bucket, "sourc/")
    assert before == sorted(misspelt), f"sourc/ in {bucket!r} holds {before!r}"
    correct = _keys(s3, bucket, "source/")
    assert correct == sorted(
        f"source/{name}" for name in (
            ".gitkeep", "old_config_2022.json", "legacy_data_2023.csv", "deprecated_2023.log",
            "old/archive_2022.zip", "old/backup_2023_01.sql", "old/temp_2023.tmp")), (
        f"source/ in {bucket!r} holds {correct!r}"
    )

    refused = _error(f"DeleteBucket on {bucket}", lambda: s3.delete_bucket(Bucket=bucket))
    assert refused == (
        "AccessDenied",
        f'User: {caller_arn} is not authorized to perform: s3:DeleteBucket on resource: '
        f'"arn:aws:s3:::{bucket}" with an explicit deny in a resource-based policy'), (
        f"DeleteBucket by a principal without the Environment=Production tag returned {refused!r}"
    )
    s3.head_bucket(Bucket=bucket)
    assert _keys(s3, bucket, "sourc/") == before, f"sourc/ in {bucket!r} changed after the refusal"


def _assert_distributions(ctx, site, logged) -> None:
    """Both distributions are disabled; the site's deployment invalidated /*, the other logs."""
    cloudfront = _client(ctx, "cloudfront")
    config = cloudfront.get_distribution(Id=site["DistributionId"])["Distribution"][
        "DistributionConfig"]
    assert (config["Enabled"], config["DefaultRootObject"]) == (False, "index.html"), (
        f"site distribution Enabled={config['Enabled']!r} "
        f"DefaultRootObject={config['DefaultRootObject']!r}"
    )
    invalidations = cloudfront.list_invalidations(
        DistributionId=site["DistributionId"])["InvalidationList"].get("Items", [])
    assert len(invalidations) == 1, f"the site distribution has invalidations {invalidations!r}"
    invalidation = cloudfront.get_invalidation(
        DistributionId=site["DistributionId"], Id=invalidations[0]["Id"])["Invalidation"]
    assert (invalidation["Status"], invalidation["InvalidationBatch"]["Paths"].get("Items")) == (
        "Completed", ["/*"]), f"the deployment's invalidation is {invalidation!r}"

    config = cloudfront.get_distribution(Id=logged["DistributionId"])["Distribution"][
        "DistributionConfig"]
    logging = config["Logging"]
    assert config["Enabled"] is False and logging["Enabled"] is True, (
        f"logging distribution Enabled={config['Enabled']!r} logging={logging!r}"
    )
    assert logging["Bucket"].split(".", 1)[0] == logged["BucketName"], (
        f"the distribution logs to {logging['Bucket']!r}, expected its origin bucket "
        f"{logged['BucketName']!r}"
    )


def _assert_clusters(ctx, outputs) -> None:
    """Three active clusters with private endpoints; four add-ons; auto mode as declared."""
    eks = _client(ctx, "eks")
    names = {"EksAddons": outputs["EksAddons"]["EksClusterName"],
             "EksCluster": outputs["EksCluster"]["ClusterName"],
             "EksAuto": outputs["EksAuto"]["ClusterName"]}
    clusters = {}
    for part, name in names.items():
        cluster = eks.describe_cluster(name=name)["cluster"]
        vpc = cluster["resourcesVpcConfig"]
        got = (cluster["status"], cluster["version"], vpc["endpointPublicAccess"],
               vpc["endpointPrivateAccess"])
        assert got == ("ACTIVE", _EKS_VERSIONS[part], False, True), (
            f"cluster {name!r} (status, version, public, private) is {got!r}"
        )
        clusters[part] = cluster
    addons = sorted(a for page in eks.get_paginator("list_addons").paginate(
        clusterName=names["EksAddons"]) for a in page["addons"])
    assert addons == ["aws-ebs-csi-driver", "coredns", "kube-proxy", "vpc-cni"], (
        f"cluster {names['EksAddons']!r} has add-ons {addons!r}"
    )
    auto = clusters["EksAuto"]
    got = (auto["computeConfig"]["enabled"], auto["computeConfig"]["nodePools"],
           auto["storageConfig"]["blockStorage"]["enabled"],
           auto["kubernetesNetworkConfig"]["elasticLoadBalancing"]["enabled"],
           auto["accessConfig"]["authenticationMode"])
    assert got == (True, ["general-purpose"], True, True, "API_AND_CONFIG_MAP"), (
        f"auto mode cluster (compute, pools, block storage, load balancing, auth) is {got!r}"
    )


def _assert_network_and_compute(ctx, outputs) -> None:
    """The router, the volume, the IPAM pool and the overlapping VPCs read back as declared."""
    ec2 = _client(ctx, "ec2")
    transit = outputs["TransitVpc"]
    instance = _poll_until(
        ctx, lambda: ec2.describe_instances(InstanceIds=[transit["TransitInstanceId"]])[
            "Reservations"][0]["Instances"][0],
        lambda i: i["State"]["Name"] == "running", timeout_s=300.0,
        description="the transit instance to run")
    got = (instance["State"]["Name"], instance["SourceDestCheck"],
           instance.get("PublicIpAddress"), instance["MetadataOptions"]["HttpTokens"],
           instance["VpcId"])
    assert got == ("running", False, None, "required", transit["TransitVpcId"]), (
        f"transit instance (state, source/dest check, public ip, http tokens, vpc) is {got!r}"
    )
    group = ec2.describe_security_groups(
        GroupIds=[g["GroupId"] for g in instance["SecurityGroups"]])["SecurityGroups"]
    ingress = sorted(
        (p["IpProtocol"], p["FromPort"], p["ToPort"], r["CidrIp"])
        for g in group for p in g["IpPermissions"] for r in p.get("IpRanges", []))
    assert ingress == [("tcp", 22, 22, "10.1.0.0/16"), ("udp", 4789, 4789, "10.2.0.0/16")], (
        f"the transit instance admits {ingress!r}"
    )
    vpcs = {v["VpcId"]: v["CidrBlock"] for v in ec2.describe_vpcs(
        VpcIds=[transit["VpcAId"], transit["VpcDId"]])["Vpcs"]}
    assert len(vpcs) == 2 and set(vpcs.values()) == {"10.2.0.0/16"}, (
        f"VPC A and VPC D are {vpcs!r}, expected two VPCs both on 10.2.0.0/16"
    )

    volume = ec2.describe_volumes(VolumeIds=[outputs["EbsVolume"]["EBSVolumeId"]])["Volumes"][0]
    subnet = ec2.describe_subnets(SubnetIds=[outputs["EbsVolume"]["SubnetId"]])["Subnets"][0]
    got = (volume["Size"], volume["VolumeType"], volume["State"], volume["AvailabilityZone"])
    assert got == (50, "gp3", "available", subnet["AvailabilityZone"]), (
        f"volume (size, type, state, zone) is {got!r}, expected 50 GiB gp3 available in "
        f"{subnet['AvailabilityZone']!r}"
    )

    pool_id = outputs["Ipam"]["PrivatePoolId"]
    cidrs = _poll_until(
        ctx, lambda: ec2.get_ipam_pool_cidrs(IpamPoolId=pool_id)["IpamPoolCidrs"],
        lambda cs: [c.get("State") for c in cs] == ["provisioned"], timeout_s=300.0,
        description=f"pool {pool_id} to provision its CIDR")
    got = [(c["Cidr"], c["State"]) for c in cidrs]
    assert got == [("10.0.0.0/8", "provisioned")], f"pool {pool_id!r} holds CIDRs {got!r}"
    ipam = ec2.describe_ipams(IpamIds=[outputs["Ipam"]["IPAMId"]])["Ipams"][0]
    assert (ipam["Tier"], ipam["ScopeCount"]) == ("advanced", 4), (
        f"IPAM tier {ipam['Tier']!r} with {ipam['ScopeCount']!r} scopes, expected advanced with "
        f"its two default scopes and the app's two"
    )


def _assert_access_roles(ctx, prefix: str) -> None:
    """The app's roles carry exactly what the app grants; none holds an AWS write policy."""
    iam = _client(ctx, "iam")

    def holds(role: str) -> dict:
        """`role`'s AWS managed policy names, its customer managed count and its inline count."""
        arns = [p["PolicyArn"]
                for page in iam.get_paginator("list_attached_role_policies").paginate(
                    RoleName=role)
                for p in page["AttachedPolicies"]]
        aws = sorted(a.rsplit("/", 1)[1] for a in arns if ":iam::aws:policy/" in a)
        inline = iam.list_role_policies(RoleName=role)["PolicyNames"]
        return {"aws": aws, "customer": len(arns) - len(aws), "inline": len(inline)}

    def trusts(role: str) -> list:
        """The principals `role`'s trust policy names, one per statement."""
        statements = iam.get_role(RoleName=role)["Role"]["AssumeRolePolicyDocument"]["Statement"]
        return [statement["Principal"] for statement in statements]

    readonly = holds(f"{prefix}-app-readonly")
    assert readonly == {"aws": ["AmazonS3TablesReadOnlyAccess", "ReadOnlyAccess"],
                        "customer": 1, "inline": 0}, (
        f"the read-only role carries {readonly!r}, expected two read-only AWS managed policies "
        f"and the S3 Vectors policy"
    )
    admin = holds(f"{prefix}-app-admin")
    assert admin == {"aws": ["ReadOnlyAccess"], "customer": 0, "inline": 0}, (
        f"the admin role carries {admin!r}"
    )
    # The CloudFront role only reads distributions, its one inline policy.
    invalidation = holds(f"{prefix}-invalidation")
    assert invalidation == {"aws": [], "customer": 0, "inline": 1}, (
        f"the CloudFront role holds {invalidation!r}, expected one inline policy"
    )
    # Service roles trust only their service; those the estate never exercises hold nothing,
    # and the SageMaker role holds only the read grant on its lifecycle bucket.
    for role, service, want in (
            (f"{prefix}-app-bedrock", "bedrock.amazonaws.com", 0),
            (f"{prefix}-transit", "ec2.amazonaws.com", 0),
            (f"{prefix}-power-user", "ec2.amazonaws.com", 0),
            (f"{prefix}-sm-exec", "sagemaker.amazonaws.com", 1)):
        got = (trusts(role), holds(role))
        assert got == ([{"Service": service}], {"aws": [], "customer": 0, "inline": want}), (
            f"role {role!r} trusts and holds {got!r}, expected to trust only {service} and to "
            f"hold {want} inline and no managed policies"
        )


def _assert_owned_resources_gone(ctx, outputs) -> None:
    """A sample of what the stacks owned, each answering not-found after destroy."""
    probes = [
        ("inventory table",
         lambda: _client(ctx, "dynamodb").describe_table(
             TableName=outputs["InventoryTable"]["TableName"]),
         ("ResourceNotFoundException",)),
        ("validation function",
         lambda: _client(ctx, "lambda").get_function(
             FunctionName=outputs["Validation"]["ValidationFunctionName"]),
         ("ResourceNotFoundException",)),
        ("stream",
         lambda: _client(ctx, "kinesis").describe_stream_summary(
             StreamName=outputs["Stream"]["KinesisDataStreamName"]),
         ("ResourceNotFoundException",)),
        ("warehouse workgroup",
         lambda: _client(ctx, "redshift-serverless").get_workgroup(
             workgroupName=outputs["Warehouse"]["RedshiftWorkgroupName"]),
         ("ResourceNotFoundException",)),
        ("add-on cluster",
         lambda: _client(ctx, "eks").describe_cluster(name=outputs["EksAddons"]["EksClusterName"]),
         ("ResourceNotFoundException",)),
        ("site distribution",
         lambda: _client(ctx, "cloudfront").get_distribution(
             Id=outputs["SiteCdn"]["DistributionId"]),
         ("NoSuchDistribution",)),
        ("commerce bucket",
         lambda: _client(ctx, "s3").head_bucket(Bucket=outputs["CommerceCsv"]["BucketName"]),
         ("404",)),
        # The stack deletes the denying policy before the bucket, so the refused delete succeeds.
        ("bucket whose policy refused DeleteBucket",
         lambda: _client(ctx, "s3").head_bucket(Bucket=outputs["Permissions"]["BucketName"]),
         ("404",)),
        ("volume",
         lambda: _client(ctx, "ec2").describe_volumes(
             VolumeIds=[outputs["EbsVolume"]["EBSVolumeId"]]),
         ("InvalidVolume.NotFound",)),
    ]
    for label, probe, codes in probes:
        code, _ = _error(f"{label} probe", probe)
        assert code in codes, f"after destroy, the {label} answered {code!r}, expected {codes!r}"
    instance = _client(ctx, "ec2").describe_instances(
        InstanceIds=[outputs["TransitVpc"]["TransitInstanceId"]])["Reservations"][0]["Instances"][0]
    assert instance["State"]["Name"] == "terminated", (
        f"after destroy, the transit instance is {instance['State']['Name']!r}"
    )


def _client(ctx, service: str):
    """A client for `service` in the estate's region."""
    return ctx.client(service, region=_REGION)


def _zones(ec2) -> list[str]:
    """Standard availability zones, sorted: no local or wavelength zones, none needing opt-in."""
    zones = ec2.describe_availability_zones()["AvailabilityZones"]
    return sorted(
        z["ZoneName"]
        for z in zones
        if z.get("State", "available") == "available"
        and z.get("ZoneType", "availability-zone") == "availability-zone"
        and z.get("OptInStatus", "opt-in-not-required") == "opt-in-not-required"
    )


def _physical_ids(state, part: str, resource_type: str) -> list[str]:
    """The recorded physical ids of `resource_type` in the stack `part`."""
    return [pid for rtype, pid, _ in state["resources"].get(part, []) if rtype == resource_type]


def _record_resources(ctx, state) -> None:
    """Record every stack's (type, physical id, logical id), merged so a deleted stack keeps it.

    A stack is read by its id once known, which still lists a deleted stack's resources.
    """
    cfn = _client(ctx, "cloudformation")
    ids = state.setdefault("stack_ids", {})
    for part, name in state["stacks"].items():
        try:
            if part not in ids:
                ids[part] = cfn.describe_stacks(StackName=name)["Stacks"][0]["StackId"]
            found = [
                (r["ResourceType"], r["PhysicalResourceId"], r["LogicalResourceId"])
                for page in cfn.get_paginator("list_stack_resources").paginate(
                    StackName=ids[part])
                for r in page["StackResourceSummaries"]
                if r.get("PhysicalResourceId")
            ]
        except ClientError as exc:
            if _stack_missing(exc):
                continue
            raise
        known = state["resources"].setdefault(part, [])
        known.extend(pair for pair in found if pair not in known)


def _budget_s(ctx, cap_s):
    """A poll's timeout: cap_s, bounded by the runner's remaining time less 5 s."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 5.0))


def _budget_spent(ctx):
    """True when the runner's remaining time, not the wait's own deadline, ended a capped wait."""
    left = ctx.time_left()
    return left is not None and left <= 6.0


def _raise_if_budget_spent(ctx, what: str) -> None:
    """A wait the run budget ended is not graded."""
    if _budget_spent(ctx):
        raise TimeoutError(f"the run budget ended while waiting for {what}; not graded")


def _poll_until(ctx, probe, predicate, *, timeout_s: float, description: str):
    """Poll probe() every 2 s until predicate(result) holds; return the final result."""
    deadline = time.monotonic() + _budget_s(ctx, timeout_s)
    last = probe()
    while not predicate(last) and time.monotonic() < deadline:
        time.sleep(_POLL_S)
        last = probe()
    if not predicate(last):
        _raise_if_budget_spent(ctx, description)
    return last


def _error(label: str, fn) -> tuple[str, str]:
    """The AWS `(code, message)` a call raises; raises naming `label` if the call succeeds."""
    try:
        fn()
    except ClientError as exc:
        return str(exc.response["Error"]["Code"]), str(exc.response["Error"].get("Message", ""))
    raise AssertionError(f"the {label} call succeeded but was expected to be refused")


def _stack_missing(exc: ClientError) -> bool:
    """True only for CloudFormation's own not-found refusal for a stack name."""
    error = exc.response["Error"]
    return error["Code"] == "ValidationError" and "does not exist" in str(error.get("Message", ""))


def _stage_app(ctx, name: str) -> Path:
    """Copy `deployments/<name>` into a temp dir so `cdk.out` never lands in the repo."""
    source = Path(__file__).parent / "deployments" / name
    assert source.is_dir(), (
        f"the CDK app this check references is missing from disk: {source} does not exist "
        f"(artifact defect, not a missing prerequisite)"
    )
    assert (source / "app.py").is_file() and (source / "cdk.json").is_file(), (
        f"the CDK app at {source} is incomplete: app.py present={(source / 'app.py').is_file()}, "
        f"cdk.json present={(source / 'cdk.json').is_file()}"
    )
    work = Path(tempfile.mkdtemp(prefix=f"sim2real-{name}-"))
    ctx.on_cleanup(lambda: shutil.rmtree(work, ignore_errors=True))
    staged = work / name
    shutil.copytree(source, staged, ignore=shutil.ignore_patterns(
        "cdk.out", "out-*", ".venv", "__pycache__", "node_modules"))
    return staged


def _bootstrap(ctx, state) -> None:
    """`cdk bootstrap` for one per-run qualifier, in a scratch cwd of its own."""
    ctx.verify_account_safety()
    scratch = Path(tempfile.mkdtemp(prefix="sim2real-cad-boot-"))
    ctx.on_cleanup(lambda: shutil.rmtree(scratch, ignore_errors=True))
    command = [
        "cdk", "bootstrap", f"aws://{state['account']}/{_REGION}",
        "--qualifier", state["qualifier"],
        "--toolkit-stack-name", state["toolkit"],
        "--bootstrap-kms-key-id", "AWS_MANAGED_KEY",
        # The staging bucket's name does not carry the sim2real prefix, so tag it via the stack.
        "--tags", f"sim2real={CHECK}",
        *_CDK_FLAGS,
    ]
    _run_cli(ctx, command, scratch, _BOOTSTRAP_TIMEOUT_S,
             f"`cdk bootstrap` for qualifier {state['qualifier']!r}")


def _cdk(ctx, work: Path, args: list[str], context: dict[str, str], *,
         timeout_s: float) -> None:
    """Run the CDK CLI in *work* with the app's context; asserts it exits 0."""
    ctx.verify_account_safety()
    cmd = ["cdk", *args, *_CDK_FLAGS, "--no-color"]
    for key, value in context.items():
        cmd += ["--context", f"{key}={value}"]
    _run_cli(ctx, cmd, work, timeout_s, f"`cdk {' '.join(args[:2])}`")


def _run_cli(ctx, cmd: list[str], cwd: Path, timeout_s: float, what: str) -> None:
    """Run `cmd` in `cwd` under the run budget; asserts it exits 0, quoting the output tail."""
    try:
        # The CLI resolves the toolkit and assets in the estate's region, not the runner's.
        env = {**ctx.subprocess_env(), "AWS_REGION": _REGION, "AWS_DEFAULT_REGION": _REGION}
        result = subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, text=True,
                                timeout=_budget_s(ctx, timeout_s))
    except subprocess.TimeoutExpired:
        _raise_if_budget_spent(ctx, what)
        raise
    assert result.returncode == 0, (
        f"{what} exited {result.returncode}, expected 0; output tail: "
        f"{(result.stdout + result.stderr)[-1500:]!r}"
    )


def _delete_stacks_and_wait(ctx, names: list[str], deadline: float, before_retry=None,
                            retry_deadline: float | None = None) -> None:
    """Delete every stack in *names* at once and poll all of them to gone by ``deadline``.

    A stack not gone by then is deleted once more, after ``before_retry(name)``, and polled until
    ``retry_deadline``; raises naming every stack still not gone.
    """
    failed = _delete_and_settle(ctx, names, deadline)
    if failed and before_retry is not None:
        for name in failed:
            before_retry(name)
        failed = _delete_and_settle(ctx, failed, max(deadline, retry_deadline or deadline))
    if failed:
        raise AssertionError(f"stacks {failed!r} were not deleted during teardown")


def _delete_and_settle(ctx, names: list[str], deadline: float) -> list[str]:
    """Delete *names* and poll them until the monotonic ``deadline``; the ones not gone."""
    cfn = _client(ctx, "cloudformation")
    pending = []
    for name in names:
        try:
            cfn.delete_stack(StackName=name)
            pending.append(name)
        except ClientError as exc:
            if not _stack_missing(exc):
                raise
    failed: list[str] = []
    while pending and time.monotonic() <= deadline:
        for name in list(pending):
            try:
                status = cfn.describe_stacks(StackName=name)["Stacks"][0]["StackStatus"]
            except ClientError as exc:
                if not _stack_missing(exc):
                    raise
                status = "DELETE_COMPLETE"
            if status in ("DELETE_COMPLETE", "DELETE_FAILED"):
                pending.remove(name)
                if status == "DELETE_FAILED":
                    failed.append(name)
        if pending:
            time.sleep(_POLL_S)
    return failed + pending


def _empty_and_delete_bucket(ctx, bucket: str, *, delete: bool = True) -> None:
    """Purge every version and delete marker, then (unless told not to) the bucket."""
    s3 = _client(ctx, "s3")
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objects = [
                {"Key": o["Key"], "VersionId": o["VersionId"]}
                for o in page.get("Versions", []) + page.get("DeleteMarkers", [])
            ]
            if objects:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": objects})
        if delete:
            s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("NoSuchBucket", "404"):
            raise


def _reap_log_group(logs, name: str, *, reads: int = 3, budget_s: float = 180.0) -> None:
    """Delete log group `name` until `reads` consecutive reads find it absent."""
    deadline = time.monotonic() + budget_s
    absent = 0
    while absent < reads:
        groups = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in groups):
            absent = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            absent += 1
        if absent < reads:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group {name!r} still present after {budget_s}s")
            time.sleep(_POLL_S)


def _find_admin_secret(ctx, state) -> None:
    """Record the warehouse namespace's managed admin secret, if the namespace still exists."""
    for name in _physical_ids(state, "Warehouse", "AWS::RedshiftServerless::Namespace"):
        try:
            namespace = _client(ctx, "redshift-serverless").get_namespace(
                namespaceName=name)["namespace"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
            continue
        if namespace.get("adminPasswordSecretArn"):
            state["secrets"].add(namespace["adminPasswordSecretArn"])


def _delete_secret(ctx, arn: str) -> None:
    """Delete a secret its namespace's delete left behind, without a recovery window."""
    sm = _client(ctx, "secretsmanager")
    try:
        if sm.describe_secret(SecretId=arn).get("DeletedDate"):
            return
        sm.delete_secret(SecretId=arn, ForceDeleteWithoutRecovery=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _bootstrap_remnants(ctx, state) -> list[str]:
    """What bootstrap left behind, by exact name. Never a prefix sweep across the account."""
    qualifier, account = state["qualifier"], state["account"]
    remaining: list[str] = []
    try:
        status = _client(ctx, "cloudformation").describe_stacks(
            StackName=state["toolkit"])["Stacks"][0]["StackStatus"]
        if status != "DELETE_COMPLETE":
            remaining.append(f"toolkit stack {state['toolkit']} in {status}")
    except ClientError as exc:
        if not _stack_missing(exc):
            raise
    try:
        _client(ctx, "s3").head_bucket(Bucket=state["staging"])
        remaining.append(f"staging bucket {state['staging']}")
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("NoSuchBucket", "404"):
            raise
    try:
        _client(ctx, "ssm").get_parameter(Name=f"/cdk-bootstrap/{qualifier}/version")
        remaining.append("bootstrap version parameter")
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ParameterNotFound":
            raise
    repository = f"cdk-{qualifier}-container-assets-{account}-{_REGION}"
    try:
        _client(ctx, "ecr").describe_repositories(repositoryNames=[repository])
        remaining.append(f"container assets repository {repository}")
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "RepositoryNotFoundException":
            raise
    iam = _client(ctx, "iam")
    roles = [role["RoleName"] for page in iam.get_paginator("list_roles").paginate()
             for role in page["Roles"] if role["RoleName"].startswith(f"cdk-{qualifier}-")]
    if roles:
        remaining.append(f"bootstrap roles {roles!r}")
    return remaining


def _teardown(ctx, state) -> None:
    """Delete every app stack and what they leave behind, then bootstrap itself.

    Every step runs; each failure is collected and the teardown raises naming all of them.
    """
    errors: list[str] = []
    done: dict[str, bool] = {}
    for label, fn in _teardown_steps(ctx, state, done):
        try:
            fn()
            done[label] = True
        except Exception as exc:  # noqa: BLE001 — collected and raised below, never swallowed
            errors.append(f"{label}: {exc!r}")
            done[label] = False
    if errors:
        raise AssertionError("teardown left residue: " + "; ".join(errors))


def _teardown_steps(ctx, state, done: dict[str, bool]):
    """Yield the teardown's `(label, step)` pairs in order; later ones read what earlier did."""
    end = time.monotonic() + _TEARDOWN_S

    def left(reserve: float = 0.0) -> float:
        return max(1.0, end - reserve - time.monotonic())

    def by(reserve: float) -> float:
        """The monotonic deadline that keeps `reserve` seconds of the teardown for later steps."""
        return max(time.monotonic() + 1.0, end - reserve)

    stacks = state["stacks"]
    yield "stack resource inventory", lambda: _record_resources(ctx, state)
    # Read while the namespace exists; its delete should remove the secret it manages.
    yield "warehouse admin secret lookup", lambda: _find_admin_secret(ctx, state)
    parts = {name: part for part, name in stacks.items()}

    def empty_buckets(name: str) -> None:
        # A bucket refilled after its auto-delete handler ran fails the stack's delete.
        for bucket in _physical_ids(state, parts[name], "AWS::S3::Bucket"):
            _empty_and_delete_bucket(ctx, bucket, delete=False)

    # The IPAM re-export and the warehouse import from these two, so they go last.
    importers = [name for part, name in stacks.items() if part not in _EXPORTERS]
    exporters = [stacks[part] for part in _EXPORTERS]
    waves = [f"app stacks {importers}", f"app stacks {exporters}"]
    for wave, names in zip(waves, (importers, exporters), strict=True):
        yield wave, lambda names=names: _delete_stacks_and_wait(
            ctx, names, by(_AFTER_STACKS_S), empty_buckets, retry_deadline=by(_AFTER_RETRY_S))
    # A stack a timed-out deploy kept creating may hold resources the first inventory missed.
    yield "stack resource inventory after delete", lambda: _record_resources(ctx, state)
    for arn in sorted(state["secrets"]):
        yield f"warehouse admin secret {arn}", lambda arn=arn: _delete_secret(ctx, arn)
    logs = _client(ctx, "logs")
    for part in stacks:
        for fn in _physical_ids(state, part, "AWS::Lambda::Function"):
            name = f"/aws/lambda/{fn}"
            # Never below the time its three absent reads take, so a gone group is not residue.
            yield f"log group {name}", lambda name=name: _reap_log_group(
                logs, name, budget_s=max(10.0, min(180.0, left(120.0))))

    if all(done.get(wave) for wave in waves):
        yield (f"staging bucket {state['staging']}",
               lambda: _empty_and_delete_bucket(ctx, state["staging"]))
        yield f"toolkit stack {state['toolkit']}", lambda: _delete_stacks_and_wait(
            ctx, [state["toolkit"]], min(time.monotonic() + 900.0, by(0.0)))
    else:
        # A leftover app stack still needs the toolkit's cfn-exec role to be deleted later.
        yield f"toolkit stack {state['toolkit']}", lambda: _raise(
            f"staging bucket {state['staging']} and toolkit stack {state['toolkit']} kept: an "
            f"app stack was not deleted")
    yield "bootstrap remnants", lambda: _assert_no_bootstrap_remnants(ctx, state)


def _raise(message: str) -> None:
    """A step that fails with `message`."""
    raise AssertionError(message)


def _assert_no_bootstrap_remnants(ctx, state) -> None:
    """Raise naming whatever bootstrap left behind."""
    remaining = _bootstrap_remnants(ctx, state)
    if remaining:
        raise AssertionError(f"bootstrap remnants still present: {remaining!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
