"""cdk-storage-estate-two-regions-serves-and-destroys."""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Any

from botocore.exceptions import ClientError
from fidelity_tests_runner import require_tools

from behavioral_harness import tags

CHECK = "cdk-storage-estate-two-regions-serves-and-destroys"
GROUP = "deploy"
SERVICES = ["apigateway", "athena", "cloudformation", "cloudwatch", "codebuild", "dynamodb", "ec2",
            "ecs", "glue", "iam", "kinesis", "lambda", "logs", "rds", "route53", "s3", "s3tables",
            "s3vectors", "secretsmanager", "sns", "sqs", "ssm", "wafv2"]

_APP = "cdk_storage_estate"
# --ci keeps the CLI off a TTY; --no-notices / --no-version-reporting keep it off the network.
_CDK_FLAGS = ("--ci", "--no-version-reporting", "--no-notices")

_BOOTSTRAP_TIMEOUT_S = 900.0
_DEPLOY_TIMEOUT_S = 4800.0
_DESTROY_TIMEOUT_S = 3600.0
#: The runner's teardown budget for this suite (its rds member's 1800 s) less a margin. Teardown
#: bounds its own waits by it: ctx.time_left() counts down the run's budget, not the teardown's.
_TEARDOWN_S = 1740.0
#: Teardown time held back from the stack deletes for the steps after them.
_AFTER_STACKS_S = 420.0
_POLL_S = 2.0

#: The logical-id prefix of the role the REST API retains as API Gateway's account CloudWatch role.
_CLOUDWATCH_ROLE_LOGICAL_ID = "WebSummaryApiCloudWatchRole"
#: The logical-id prefix of the awslogs group the task definition retains.
_TASK_LOG_GROUP_LOGICAL_ID = "TaskDefECSContainerLogGroup"

#: The estate's two regions, as the scenario declares them; every client names one explicitly.
_PRIMARY = "us-east-1"  # region-pinned: the scenario deploys its estate here
_SECONDARY = "us-west-2"  # region-pinned: the scenario's second region for two of its stacks

#: The stack parts in the primary region, in the app's order, and those in the secondary region.
_PRIMARY_PARTS = (
    "AppRoles", "AthenaTable", "AthenaWorkgroup", "CodeBuild", "WebSummary", "WorkTable",
    "ItemsTable", "StatusTable", "TagTable", "FlowLogs", "Dns", "BucketPair", "BucketPolicyUsers",
    "BucketSet", "OrderBucket", "DevBucket", "VectorBucket", "KmsBucket", "CsvBucket",
    "TimedUploads", "ExportTables", "TableBucket", "DataStore", "StreamTables", "Ecs",
    "MonitoredBuckets", "SsmNodes", "WebAcl",
)
_SECONDARY_PARTS = ("StreamTablesPeer", "Fanout")

_PEOPLE_CSV = b"Name,Age,City\nJohn,25,New York\nJane,30,London\nBob,35,Paris"
_PRODUCTS_CSV = (
    b"product_id,name,category,price,stock,description\n"
    b"        PROD001,Gaming Laptop,Electronics,1299.99,10,High-performance gaming laptop\n"
    b"        PROD002,Wireless Mouse,Electronics,29.99,50,Ergonomic wireless mouse\n"
    b"        PROD003,Coffee Maker,Appliances,79.99,25,Programmable coffee maker\n"
    b"        PROD004,Running Shoes,Sports,89.99,30,Professional running shoes\n"
    b"        PROD005,Backpack,Accessories,49.99,40,Water-resistant backpack"
)


@tags("axis:happy-path", "cap:c2", "cap:c3", "concern:data-plane", "concern:deploy",
      "concern:e2e", "concern:eventing", "concern:negative-classes", "dp:api", "plane:control",
      "plane:data", "resource:account-singleton:apigateway-account")
def run(ctx) -> None:
    """A thirty-stack CDK estate in two regions deploys, serves, and destroys all but what it keeps.

    Its tables, buckets, queries, build, stream, fan-out, service and managed nodes serve; a
    duplicate CNAME and a keyless task item are refused.
    """
    ctx.verify_account_safety()
    require_tools("cdk", "node")

    account = _client(ctx, "sts", _PRIMARY).get_caller_identity()["Account"]
    apigw = _client(ctx, "apigateway", _PRIMARY)

    qualifier = ctx.unique_name("q")[:10]
    prefix = ctx.unique_name("sim2real-ds-")
    regions = ({part: _PRIMARY for part in _PRIMARY_PARTS}
               | {part: _SECONDARY for part in _SECONDARY_PARTS})
    state: dict[str, Any] = {
        "account": account,
        "qualifier": qualifier,
        "toolkit": ctx.unique_name("sim2real-cdktk-"),
        "bootstrap_regions": (_PRIMARY, _SECONDARY),
        "stacks": {part: f"{prefix}-{part}" for part in regions},
        "regions": regions,
        "resources": {},
        "prior_cloudwatch_role": apigw.get_account().get("cloudwatchRoleArn", ""),
        "cloudwatch_role": None,
    }
    work = _stage_app(ctx, _APP)
    # Registered before anything exists, so a run that fails anywhere still reaps all of it.
    ctx.on_cleanup(lambda: _teardown(ctx, state))

    context = {
        "account": account, "region": _PRIMARY, "peer_region": _SECONDARY, "prefix": prefix,
        "qualifier": qualifier,
        "azs": ",".join(_zones(_client(ctx, "ec2", _PRIMARY))),
        "peer_azs": ",".join(_zones(_client(ctx, "ec2", _SECONDARY))),
        "sles_ami": _sles_image(ctx),
    }

    _bootstrap(ctx, state)
    try:
        _cdk(ctx, work, ["deploy", "--all", "--require-approval", "never", "--concurrency", "5",
                         "--tags", f"sim2real={CHECK}"], context, timeout_s=_DEPLOY_TIMEOUT_S)
    finally:
        _record_resources(ctx, state)

    # 1. every stack of the estate is CREATE_COMPLETE, in its own region.
    outputs: dict[str, dict[str, str]] = {}
    for part, name in state["stacks"].items():
        stack = _client(ctx, "cloudformation", regions[part]).describe_stacks(
            StackName=name)["Stacks"][0]
        assert stack["StackStatus"] == "CREATE_COMPLETE", (
            f"stack {name!r} in {regions[part]} is {stack['StackStatus']!r}, expected "
            f"CREATE_COMPLETE"
        )
        outputs[part] = {o["OutputKey"]: o["OutputValue"] for o in stack.get("Outputs", [])}

    # 2. the estate serves.
    _assert_app_roles(ctx, outputs["AppRoles"])
    _assert_workgroup_queries(ctx, outputs["AthenaWorkgroup"], outputs["AthenaTable"])
    _assert_build_runs_node(ctx, outputs["CodeBuild"])
    _assert_web_summary_api(ctx, outputs["WebSummary"])
    _assert_account_cloudwatch_role_is_the_stacks(ctx, state)
    _assert_work_table(ctx, outputs["WorkTable"])
    _assert_seeded_tables(ctx, outputs)
    _assert_export_tables(ctx, outputs["ExportTables"])
    _assert_flow_logs(ctx, outputs["FlowLogs"])
    _assert_private_dns(ctx, outputs["Dns"])
    _assert_bucket_objects(ctx, outputs)
    _assert_bucket_configuration(ctx, outputs)
    _assert_bucket_policy_grants_only_dev(ctx, outputs["BucketPolicyUsers"])
    _assert_vectors_and_tables(ctx, outputs["VectorBucket"], outputs["TableBucket"])
    _assert_data_store(ctx, state, outputs["DataStore"])
    for part in ("StreamTables", "StreamTablesPeer"):
        _assert_table_streams_to_kinesis(ctx, outputs[part], regions[part])
    _assert_cluster_capacity_and_service(ctx, outputs["Ecs"])
    _assert_topic_fans_out(ctx, outputs["Fanout"], _SECONDARY)
    _assert_managed_nodes(ctx, outputs["SsmNodes"])
    _assert_web_acl(ctx, outputs["WebAcl"])

    # 3. destroy removes every stack and what each owns, except what the app retains. The capacity
    # provider protects its instances from scale-in, which holds the group's delete for minutes.
    _unprotect_instances(ctx, state, "Ecs")
    _cdk(ctx, work, ["destroy", "--all", "--force"], context, timeout_s=_DESTROY_TIMEOUT_S)
    for part, name in state["stacks"].items():
        cfn = _client(ctx, "cloudformation", regions[part])
        gone = _error(f"DescribeStacks on destroyed stack {name}",
                      lambda cfn=cfn, name=name: cfn.describe_stacks(StackName=name))
        assert gone == ("ValidationError", f"Stack with id {name} does not exist"), (
            f"after `cdk destroy --all`, DescribeStacks on {name!r} in {regions[part]} returned "
            f"{gone!r}"
        )
    _assert_owned_resources_gone(ctx, outputs)
    _assert_retained_resources_remain(ctx, state)


def _assert_app_roles(ctx, out) -> None:
    """The app roles read only; the unused Bedrock role trusts only Bedrock and holds nothing."""
    iam = _client(ctx, "iam", _PRIMARY)

    def holds(role: str) -> dict:
        """`role`'s managed policy names, sorted, and its inline policy names."""
        pages = iam.get_paginator("list_attached_role_policies").paginate(RoleName=role)
        managed = sorted(p["PolicyName"] for page in pages for p in page["AttachedPolicies"])
        return {"managed": managed, "inline": iam.list_role_policies(RoleName=role)["PolicyNames"]}

    admin = holds(out["AdminRoleName"])
    assert admin == {"managed": ["ReadOnlyAccess"], "inline": []}, (
        f"role {out['AdminRoleName']!r} holds {admin!r}"
    )
    readonly = holds(out["ReadOnlyRoleName"])
    expected = {"managed": sorted(["ReadOnlyAccess", "AmazonS3TablesReadOnlyAccess",
                                   out["VectorsPolicyName"]]), "inline": []}
    assert readonly == expected, (
        f"role {out['ReadOnlyRoleName']!r} holds {readonly!r}, expected "
        f"{expected!r}"
    )
    bedrock = out["BedrockRoleName"]
    statements = iam.get_role(RoleName=bedrock)["Role"]["AssumeRolePolicyDocument"]["Statement"]
    got = {"trust": [s["Principal"] for s in statements], **holds(bedrock)}
    assert got == {"trust": [{"Service": "bedrock.amazonaws.com"}], "managed": [], "inline": []}, (
        f"role {bedrock!r} trusts and holds {got!r}, expected only bedrock.amazonaws.com and no "
        f"policy"
    )


def _assert_workgroup_queries(ctx, out, table_out) -> None:
    """The executor's two queries succeed under the workgroup, and a query reads the text table."""
    lam = _client(ctx, "lambda", _PRIMARY)
    athena = _client(ctx, "athena", _PRIMARY)
    bucket = out["QueryResultsBucket"]
    result = lam.invoke(FunctionName=out["LambdaFunctionName"], Payload=b"{}")
    assert result["StatusCode"] == 200 and "FunctionError" not in result, (
        f"Invoke of {out['LambdaFunctionName']!r} returned {result['StatusCode']!r} "
        f"FunctionError={result.get('FunctionError')!r}"
    )
    payload = json.loads(result["Payload"].read())
    assert payload["statusCode"] == 200, payload
    started = json.loads(payload["body"])
    assert [q["query"] for q in started] == [1, 2], started

    count = _run_query(ctx, athena, out["WorkgroupName"], query_id=started[0]["query_id"])
    assert count["location"] == f"s3://{bucket}/results/{started[0]['query_id']}.csv", count
    assert count["rows"] == [["_col0"], ["0"]], (
        f"COUNT(*) over the empty analytics table returned {count['rows']!r}"
    )
    listing = _run_query(ctx, athena, out["WorkgroupName"], query_id=started[1]["query_id"])
    assert listing["rows"] == [["name", "created_date"]], (
        f"the LIMIT 10 query over the empty table returned {listing['rows']!r}"
    )

    # LazySimpleSerDe splits on ctrl-A by default.
    _client(ctx, "s3", _PRIMARY).put_object(
        Bucket=table_out["BucketName"], Key="data/rows.txt",
        Body=b"1\x01alpha\x012024-01-15 10:00:00\n2\x01beta\x012024-01-15 11:00:00\n")
    rows = _run_query(
        ctx, athena, out["WorkgroupName"],
        sql=f'SELECT id, name FROM "{table_out["DatabaseName"]}"."{table_out["TableName"]}" '
            f"ORDER BY id")
    assert rows["rows"] == [["id", "name"], ["1", "alpha"], ["2", "beta"]], (
        f"the text table read back {rows['rows']!r}"
    )
    assert rows["location"].startswith(f"s3://{bucket}/results/"), (
        f"the workgroup enforces its output location, but the query wrote to {rows['location']!r}"
    )


def _run_query(ctx, athena, workgroup: str, *, sql: str | None = None,
               query_id: str | None = None) -> dict:
    """Start `sql` (or follow `query_id`) to SUCCEEDED; its output location and rows."""
    if query_id is None:
        query_id = athena.start_query_execution(QueryString=sql, WorkGroup=workgroup)[
            "QueryExecutionId"]
    execution = _poll_until(
        ctx, lambda: athena.get_query_execution(QueryExecutionId=query_id)["QueryExecution"],
        lambda e: e["Status"]["State"] in ("SUCCEEDED", "FAILED", "CANCELLED"),
        timeout_s=300.0, description=f"query {query_id} to finish")
    assert execution["Status"]["State"] == "SUCCEEDED", execution["Status"]
    assert execution["WorkGroup"] == workgroup, execution
    rows = [
        [d.get("VarCharValue") for d in row["Data"]]
        for page in athena.get_paginator("get_query_results").paginate(QueryExecutionId=query_id)
        for row in page["ResultSet"]["Rows"]
    ]
    return {"location": execution["ResultConfiguration"]["OutputLocation"], "rows": rows}


def _assert_build_runs_node(ctx, out) -> None:
    """A build of the project succeeds and logs the Node.js major its install phase selects."""
    codebuild = _client(ctx, "codebuild", _PRIMARY)
    build_id = codebuild.start_build(projectName=out["ProjectName"])["build"]["id"]
    build = _poll_until(
        ctx, lambda: codebuild.batch_get_builds(ids=[build_id])["builds"][0],
        lambda b: b["buildComplete"], timeout_s=900.0, description=f"build {build_id}")
    assert build["buildStatus"] == "SUCCEEDED", (
        f"build {build_id!r} ended {build['buildStatus']!r}: "
        f"{[(p['phaseType'], p.get('phaseStatus')) for p in build.get('phases', [])]!r}"
    )
    assert build["environment"]["image"] == out["BuildImageID"], build["environment"]
    install = [p for p in build["phases"] if p["phaseType"] == "INSTALL"]
    assert [p.get("phaseStatus") for p in install] == ["SUCCEEDED"], install
    group, stream = build["logs"]["groupName"], build["logs"]["streamName"]
    logs = _client(ctx, "logs", _PRIMARY)
    version = re.compile(rf"^v{out['NodeVersion']}\.\d+\.\d+$")

    def node_lines() -> list[str]:
        try:
            events = logs.get_log_events(logGroupName=group, logStreamName=stream,
                                         startFromHead=True)["events"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return []
            raise
        return [e["message"].strip() for e in events if version.match(e["message"].strip())]

    lines = _poll_until(ctx, node_lines, bool, timeout_s=180.0,
                        description=f"`node -v` in {group}/{stream}")
    assert lines, f"no line of {group}/{stream} is a Node.js {out['NodeVersion']} version"


def _assert_web_summary_api(ctx, out) -> None:
    """Each method answers the table's seeded rows through the function; the GSI agrees."""
    apigw = _client(ctx, "apigateway", _PRIMARY)
    api_id = out["RestApiId"]
    by_path = {r.get("path"): r["id"]
               for r in apigw.get_resources(restApiId=api_id, limit=500)["items"]}

    def get(path: str) -> Any:
        answer = apigw.test_invoke_method(restApiId=api_id, resourceId=by_path[path],
                                          httpMethod="GET")
        assert answer["status"] == 200, (
            f"GET {path} returned {answer['status']!r}; log tail {answer.get('log', '')[-600:]!r}"
        )
        return json.loads(answer["body"])

    assert get("/count") == {"count": 2}, "GET /count does not count the two completed rows"
    workflows = get("/workflows")
    assert sorted(workflows["workflows"]) == ["wf-alpha", "wf-beta"], workflows
    samples = get("/samples")
    assert sorted(s["id"]["S"] for s in samples) == ["web-001", "web-002", "web-003"], samples

    ddb = _client(ctx, "dynamodb", _PRIMARY)
    ids = _poll_until(
        ctx, lambda: sorted(i["id"]["S"] for i in ddb.query(
            TableName=out["DynamoDBTableName"], IndexName="WorkflowIndex",
            KeyConditionExpression="workflowId = :w",
            ExpressionAttributeValues={":w": {"S": "wf-alpha"}})["Items"]),
        lambda got: got == ["web-001", "web-003"], timeout_s=60.0,
        description="the WorkflowIndex to hold wf-alpha's rows")
    assert ids == ["web-001", "web-003"], f"WorkflowIndex wf-alpha holds {ids!r}"


def _assert_account_cloudwatch_role_is_the_stacks(ctx, state) -> None:
    """The REST API's account resource points API Gateway's CloudWatch role at the stack's role."""
    _find_cloudwatch_role(state)
    ours = state["cloudwatch_role"]
    assert ours, (
        f"the WebSummary stack has no {_CLOUDWATCH_ROLE_LOGICAL_ID}* role: "
        f"{state['resources'].get('WebSummary', [])!r}"
    )
    arn = _client(ctx, "apigateway", _PRIMARY).get_account().get("cloudwatchRoleArn", "")
    assert arn.rsplit("/", 1)[-1] == ours, (
        f"the account's API Gateway CloudWatch role is {arn!r}, not the stack's role {ours!r}"
    )


def _assert_work_table(ctx, out) -> None:
    """The task GSIs answer by status and assignee; an item without its sort key is refused."""
    ddb = _client(ctx, "dynamodb", _PRIMARY)
    table = out["TableName"]

    def by_index(index: str, key: str, value: str) -> list[str]:
        items = ddb.query(TableName=table, IndexName=index,
                          KeyConditionExpression=f"{key} = :v",
                          ExpressionAttributeValues={":v": {"S": value}})["Items"]
        return sorted(i["TaskId"]["S"] for i in items)

    blocked = ["TASK006", "TASK012", "TASK017"]
    got = _poll_until(ctx, lambda: by_index("TaskStatus_CreationTime", "TaskStatus", "BLOCKED"),
                      lambda g: g == blocked, timeout_s=60.0,
                      description="TaskStatus_CreationTime to hold the BLOCKED tasks")
    assert got == blocked, f"TaskStatus_CreationTime BLOCKED holds {got!r}"
    user4 = ["TASK004", "TASK008", "TASK012", "TASK016", "TASK020"]
    got = _poll_until(ctx, lambda: by_index("AssignedTo_TaskStatus", "AssignedTo",
                                            "user4@example.com"),
                      lambda g: g == user4, timeout_s=60.0,
                      description="AssignedTo_TaskStatus to hold user4's tasks")
    assert got == user4, f"AssignedTo_TaskStatus user4@example.com holds {got!r}"
    item = ddb.get_item(TableName=table, ConsistentRead=True,
                        Key={"ContentId": {"S": out["ContentId"]}, "TaskId": {"S": "TASK012"}})
    assert item.get("Item", {}).get("Description") == {"S": "Database backup"}, item

    # CONTROL: a task with both keys is stored.
    control = ctx.unique_name("CONT-")
    ddb.put_item(TableName=table, Item={"ContentId": {"S": control}, "TaskId": {"S": "TASK900"},
                                        "TaskStatus": {"S": "PENDING"}})
    stored = ddb.get_item(TableName=table, ConsistentRead=True,
                          Key={"ContentId": {"S": control}, "TaskId": {"S": "TASK900"}})
    assert stored.get("Item", {}).get("TaskStatus") == {"S": "PENDING"}, stored
    # REFUSAL: the same item without its sort key.
    keyless = ctx.unique_name("CONT-")
    refused = _error("PutItem without TaskId", lambda: ddb.put_item(
        TableName=table, Item={"ContentId": {"S": keyless}, "TaskStatus": {"S": "PENDING"}}))
    assert refused == ("ValidationException",
                       "One or more parameter values were invalid: Missing the key TaskId in the "
                       "item"), f"PutItem without the sort key returned {refused!r}"
    left = ddb.query(TableName=table, ConsistentRead=True,
                     KeyConditionExpression="ContentId = :c",
                     ExpressionAttributeValues={":c": {"S": keyless}})["Items"]
    assert left == [], f"the refused PutItem left items under {keyless!r}: {left!r}"


def _assert_seeded_tables(ctx, outputs) -> None:
    """The seeded tables answer their status filters, and the deploy-time count matches a scan."""
    ddb = _client(ctx, "dynamodb", _PRIMARY)

    def scan_ids(table: str, expression: str, values: dict | None = None) -> list[str]:
        kwargs: dict[str, Any] = {"TableName": table, "FilterExpression": expression,
                                  "ExpressionAttributeNames": {"#s": "status"},
                                  "ConsistentRead": True}
        if values:
            kwargs["ExpressionAttributeValues"] = values
        return sorted(i["id"]["S"] for page in ddb.get_paginator("scan").paginate(**kwargs)
                      for i in page["Items"])

    items = outputs["ItemsTable"]["TableName"]
    assert outputs["ItemsTable"]["AttributeNames"] == "status", outputs["ItemsTable"]
    active = {":a": {"S": "active"}}
    assert scan_ids(items, "#s = :a", active) == ["user-001", "user-003"]
    assert scan_ids(items, "attribute_not_exists(#s)") == [
        "website-001", "website-002", "website-003"]
    statuses = outputs["StatusTable"]["TableName"]
    assert scan_ids(statuses, "#s = :a", active) == ["user-001", "user-005"]
    assert scan_ids(statuses, "#s IN (:p, :x)", {":p": {"S": "pending"},
                                                 ":x": {"S": "suspended"}}) == [
        "user-003", "user-004"]

    tagged = outputs["TagTable"]
    assert tagged["RecordCount"] == "2", (
        f"the deploy-time scan counted {tagged['RecordCount']!r} empty-tag resolved records, "
        f"expected 2"
    )
    counted = ddb.scan(TableName=tagged["TableName"], Select="COUNT", ConsistentRead=True,
                       FilterExpression="tag = :empty_tag AND ResolvedAt > :zero",
                       ExpressionAttributeValues={":empty_tag": {"S": ""}, ":zero": {"N": "0"}})
    assert (counted["Count"], counted["ScannedCount"]) == (2, 3), counted


def _assert_export_tables(ctx, out) -> None:
    """Each recovery-enabled table holds its two rows; the export bucket holds the export layout."""
    ddb = _client(ctx, "dynamodb", _PRIMARY)
    s3 = _client(ctx, "s3", _PRIMARY)
    for kind, singular in (("Users", "user"), ("Products", "product"), ("Orders", "order"),
                           ("Inventory", "inventory")):
        table = out[f"{kind}TableName"]
        ids = sorted(i["id"]["S"] for i in ddb.scan(TableName=table, ConsistentRead=True)["Items"])
        assert ids == [f"{singular}_1", f"{singular}_2"], f"table {table!r} holds {ids!r}"
        recovery = ddb.describe_continuous_backups(TableName=table)[
            "ContinuousBackupsDescription"]["PointInTimeRecoveryDescription"]
        assert recovery["PointInTimeRecoveryStatus"] == "ENABLED", (table, recovery)
    bucket = out["BucketName"]
    keys = sorted(o["Key"] for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket)
                  for o in page.get("Contents", []))
    assert len(keys) == 17 and f"{out['Path']}manifest-files.json" in keys, (
        f"the export bucket {bucket!r} holds {keys!r}"
    )
    summary = json.loads(s3.get_object(Bucket=bucket, Key=f"{out['Path']}manifest-summary.json")[
        "Body"].read())
    assert (summary["itemCount"], summary["outputFormat"]) == (2, "DYNAMODB_JSON"), summary
    policy = json.loads(s3.get_bucket_policy(Bucket=bucket)["Policy"])
    granted = [st for st in policy["Statement"]
               if st.get("Principal") == {"Service": "dynamodb.amazonaws.com"}]
    assert len(granted) == 1 and "s3:PutObject" in granted[0]["Action"], policy


def _assert_flow_logs(ctx, out) -> None:
    """Both ENIs deliver flow logs, the second subnet denies all ingress, and the SG is VPC-only."""
    ec2 = _client(ctx, "ec2", _PRIMARY)
    enis = {out["AcceptedENIId"]: out["FlowLogGroup1Name"],
            out["RejectedENIId"]: out["FlowLogGroup2Name"]}
    flows = ec2.describe_flow_logs(Filters=[{"Name": "resource-id", "Values": list(enis)}])[
        "FlowLogs"]
    got = {f["ResourceId"]: (f["LogGroupName"], f["TrafficType"], f["FlowLogStatus"],
                             f["DeliverLogsStatus"]) for f in flows}
    assert got == {eni: (group, "ALL", "ACTIVE", "SUCCESS") for eni, group in enis.items()}, got

    acls = ec2.describe_network_acls(Filters=[
        {"Name": "association.subnet-id", "Values": [out["RestrictedSubnetId"]]}])["NetworkAcls"]
    assert len(acls) == 1, acls
    ingress = sorted((e["RuleNumber"], e["Protocol"], e["RuleAction"], e.get("CidrBlock"))
                     for e in acls[0]["Entries"] if not e["Egress"] and e["RuleNumber"] < 32767)
    assert ingress == [(100, "-1", "deny", "0.0.0.0/0")], f"the NACL's ingress is {ingress!r}"

    group = ec2.describe_security_groups(GroupIds=[out["SecurityGroup1"]])["SecurityGroups"][0]
    rules = [(p["IpProtocol"], p.get("FromPort"), p.get("ToPort"),
              sorted(r["CidrIp"] for r in p.get("IpRanges", []))) for p in group["IpPermissions"]]
    assert rules == [("tcp", 80, 80, [out["VpcCidr"]])], f"SG ingress is {rules!r}"

    ids = [out["Instance1Id"], out["Instance2Id"]]
    instances = _poll_until(
        ctx, lambda: [i for r in ec2.describe_instances(InstanceIds=ids)["Reservations"]
                      for i in r["Instances"]],
        lambda got: all(i["State"]["Name"] == "running" for i in got), timeout_s=300.0,
        description="both traffic instances to run")
    by_id = {i["InstanceId"]: i for i in instances}
    for iid, group_id in zip(ids, (out["SecurityGroup1"], out["SecurityGroup2"]), strict=True):
        instance = by_id[iid]
        assert instance["State"]["Name"] == "running", instance["State"]
        assert instance["VpcId"] == out["VpcId"], instance["VpcId"]
        assert instance["MetadataOptions"]["HttpTokens"] == "required", instance["MetadataOptions"]
        assert "PublicIpAddress" not in instance, f"instance {iid!r} has a public address"
        assert [g["GroupId"] for g in instance["SecurityGroups"]] == [group_id], instance


def _assert_private_dns(ctx, out) -> None:
    """The private zone's CNAME names the endpoint; a second CREATE of it is refused."""
    route53 = _client(ctx, "route53", _PRIMARY)
    zone_id = out["HostedZoneId"]
    zone = route53.get_hosted_zone(Id=zone_id)
    assert zone["HostedZone"]["Config"]["PrivateZone"] is True, zone["HostedZone"]
    assert zone["VPCs"] == [{"VPCRegion": _PRIMARY, "VPCId": out["VPCId"]}], zone["VPCs"]
    endpoint = _client(ctx, "ec2", _PRIMARY).describe_vpc_endpoints(
        VpcEndpointIds=[out["VPCEEndpointId"]])[
        "VpcEndpoints"][0]
    assert endpoint["State"].lower() == "available", endpoint["State"]
    name = f"{out['CNAMERecord']}."

    def cname() -> list[tuple]:
        sets = route53.list_resource_record_sets(HostedZoneId=zone_id)["ResourceRecordSets"]
        return [(s.get("TTL"), [r["Value"] for r in s["ResourceRecords"]])
                for s in sets if s["Name"] == name and s["Type"] == "CNAME"]

    # CONTROL: the record the stack created.
    assert cname() == [(300, [out["VPCEEndpointDNS"]])], (
        f"{name} is {cname()!r}, expected one CNAME to {out['VPCEEndpointDNS']!r} with TTL 300"
    )
    refused = _error("CREATE of an existing CNAME", lambda: route53.change_resource_record_sets(
        HostedZoneId=zone_id, ChangeBatch={"Changes": [{
            "Action": "CREATE",
            "ResourceRecordSet": {"Name": name, "Type": "CNAME", "TTL": 60,
                                  "ResourceRecords": [{"Value": f"other.{out['CNAMERecord']}"}]},
        }]}))
    assert refused == ("InvalidChangeBatch",
                       f"[Tried to create resource record set [name='{name}', type='CNAME'] but "
                       f"it already exists]"), f"the duplicate CREATE returned {refused!r}"
    assert cname() == [(300, [out["VPCEEndpointDNS"]])], (
        f"after the refused CREATE, {name} is {cname()!r}"
    )


def _assert_bucket_objects(ctx, outputs) -> None:
    """Every deployed object reads back byte for byte; the empty buckets hold no version."""
    s3 = _client(ctx, "s3", _PRIMARY)
    expected = [
        ("BucketPair", "Bucket1Name", "mydocuments/sample.txt", b"Hello world!!."),
        ("BucketPair", "Bucket2Name", "yourdocuments/sample.txt", b"Hello world!!."),
        ("BucketSet", "BucketWithFile", "samplefile.txt", b"Hello, this is a sample text file!"),
        ("OrderBucket", "BucketName", "documents/sample.txt", b"Hello world!!."),
        ("DevBucket", "BucketName", "dev_data.txt", b"sample text file uploaded to S3."),
        ("KmsBucket", "BucketName", "sample.csv", _PEOPLE_CSV),
        ("CsvBucket", "CsvBucketName", "products.csv", _PRODUCTS_CSV),
        ("TimedUploads", "BucketName", "prod_data.txt", b"Production data for e-commerce system"),
        ("TimedUploads", "BucketName", "archive_data.txt",
         b"Archived records from 2021 migration"),
        ("MonitoredBuckets", "S3BucketWithLifeCycleRules", "example.txt", b"Hello, World!"),
    ]
    got: dict[tuple[str, str], dict] = {}
    for part, key_output, key, body in expected:
        bucket = outputs[part][key_output]
        obj = s3.get_object(Bucket=bucket, Key=key)
        data = obj["Body"].read()
        assert data == body, f"s3://{bucket}/{key} holds {data!r}, expected {body!r}"
        got[(part, key)] = obj
    assert got[("KmsBucket", "sample.csv")]["ServerSideEncryption"] == "aws:kms"
    assert got[("MonitoredBuckets", "example.txt")]["ContentType"] == "text/plain"
    total = outputs["MonitoredBuckets"]["TotalBucketSize"]
    assert total == str(len(b"Hello, World!")), (
        f"the deploy-time size of the lifecycle bucket is {total!r}, expected its one object's"
    )
    first = got[("TimedUploads", "prod_data.txt")]["LastModified"]
    second = got[("TimedUploads", "archive_data.txt")]["LastModified"]
    assert second > first, (
        f"archive_data.txt was written {second!r}, not after prod_data.txt {first!r}"
    )

    users = outputs["BucketPolicyUsers"]
    data = json.loads(s3.get_object(Bucket=users["BucketName"], Key="test-data.json")[
        "Body"].read())
    assert data == json.loads(users["Content"]), f"test-data.json holds {data!r}"

    empty = [outputs["BucketSet"][f"EmptyBucket{i}"] for i in (1, 2, 3)]
    empty += [outputs["MonitoredBuckets"]["EmptyS3Bucket1"],
              outputs["MonitoredBuckets"]["EmptyS3Bucket2"],
              outputs["DataStore"]["S3BucketName"]]
    for bucket in empty:
        versions = s3.list_object_versions(Bucket=bucket)
        held = versions.get("Versions", []) + versions.get("DeleteMarkers", [])
        assert held == [], f"bucket {bucket!r} should be empty and holds {held!r}"


def _assert_bucket_configuration(ctx, outputs) -> None:
    """The monitored buckets keep their tiering, metrics, lifecycle, tags and alarms."""
    s3 = _client(ctx, "s3", _PRIMARY)
    out = outputs["MonitoredBuckets"]
    first, second, third = out["AllS3BucketNames"].split(", ")
    assert (first, second, third) == (out["EmptyS3Bucket1"], out["S3BucketWithAlarm"],
                                      out["S3BucketWithLifeCycleRules"]), out
    tiering = s3.list_bucket_intelligent_tiering_configurations(Bucket=first)[
        "IntelligentTieringConfigurationList"]
    assert [(t["Id"], sorted((x["AccessTier"], x["Days"]) for x in t["Tierings"]))
            for t in tiering] == [("MyIntelligentTieringConfig",
                                   [("ARCHIVE_ACCESS", 90), ("DEEP_ARCHIVE_ACCESS", 180)])], tiering
    assert "Status" not in s3.get_bucket_versioning(Bucket=first), "bucket1 is unversioned"
    assert s3.get_bucket_versioning(Bucket=second).get("Status") == "Enabled"
    metrics = s3.list_bucket_metrics_configurations(Bucket=second)["MetricsConfigurationList"]
    assert [m["Id"] for m in metrics] == ["EntireBucketMetrics"], metrics
    rules = s3.get_bucket_lifecycle_configuration(Bucket=third)["Rules"]
    assert len(rules) == 6 and all(r["Status"] == "Enabled" for r in rules), rules
    expirations = sorted(r["Expiration"]["Days"] for r in rules if "Expiration" in r)
    assert expirations == [7, 30, 365], f"lifecycle expirations are {expirations!r}"
    tag_set = {t["Key"]: t["Value"] for t in s3.get_bucket_tagging(Bucket=third)["TagSet"]}
    assert tag_set.get("BucketOwner") == "TeamA", tag_set
    ownership = s3.get_bucket_ownership_controls(Bucket=third)["OwnershipControls"]["Rules"]
    assert ownership == [{"ObjectOwnership": out["ACLStatus3"]}], ownership

    alarms = _client(ctx, "cloudwatch", _PRIMARY).describe_alarms(
        AlarmNames=[out["NumberOfObjectsAlarmName"], out["BucketSizeAlarmName"]])["MetricAlarms"]
    got = sorted((a["MetricName"], a["Threshold"], a["ComparisonOperator"],
                  {d["Name"]: d["Value"] for d in a["Dimensions"]}) for a in alarms)
    assert got == [
        ("BucketSizeBytes", 5000000000.0, "GreaterThanThreshold",
         {"BucketName": second, "StorageType": "StandardStorage"}),
        ("NumberOfObjects", 1000000.0, "GreaterThanThreshold",
         {"BucketName": second, "StorageType": "AllStorageTypes"}),
    ], got

    block = s3.get_public_access_block(Bucket=outputs["OrderBucket"]["BucketName"])[
        "PublicAccessBlockConfiguration"]
    assert block == {"BlockPublicAcls": True, "IgnorePublicAcls": True,
                     "BlockPublicPolicy": True, "RestrictPublicBuckets": True}, block


def _assert_bucket_policy_grants_only_dev(ctx, out) -> None:
    """Evaluated with the bucket policy, the dev user may read the object; the staging user not."""
    iam = _client(ctx, "iam", _PRIMARY)
    bucket = out["BucketName"]
    policy = _client(ctx, "s3", _PRIMARY).get_bucket_policy(Bucket=bucket)["Policy"]
    decisions = {}
    for user in (out["DevProfileUserName"], out["StagingProfileUserName"]):
        arn = iam.get_user(UserName=user)["User"]["Arn"]
        result = iam.simulate_principal_policy(
            PolicySourceArn=arn, ActionNames=["s3:GetObject"],
            ResourceArns=[f"arn:aws:s3:::{bucket}/test-data.json"], ResourcePolicy=policy,
        )["EvaluationResults"]
        decisions[user] = [r["EvalDecision"] for r in result]
    assert decisions == {out["DevProfileUserName"]: ["allowed"],
                         out["StagingProfileUserName"]: ["implicitDeny"]}, decisions


def _assert_vectors_and_tables(ctx, vectors_out, tables_out) -> None:
    """A vector put into the first index is its own nearest neighbour; the table bucket is empty."""
    s3v = _client(ctx, "s3vectors", _PRIMARY)
    bucket = vectors_out["VectorBucketName"]
    for arn in (vectors_out["FirstVectorIndex"], vectors_out["SecondVectorIndex"]):
        index = s3v.get_index(indexArn=arn)["index"]
        assert (index["dimension"], index["distanceMetric"], index["dataType"]) == (
            123, "cosine", "float32"), index
    name = "index-name-99"
    unit = [[1.0 if i == j else 0.0 for i in range(123)] for j in range(2)]
    s3v.put_vectors(vectorBucketName=bucket, indexName=name, vectors=[
        {"key": "first", "data": {"float32": unit[0]}},
        {"key": "second", "data": {"float32": unit[1]}},
    ])
    got = s3v.get_vectors(vectorBucketName=bucket, indexName=name, keys=["first"],
                          returnData=True)["vectors"]
    assert [(v["key"], v["data"]["float32"]) for v in got] == [("first", unit[0])], got
    nearest = _poll_until(
        ctx, lambda: s3v.query_vectors(vectorBucketName=bucket, indexName=name, topK=1,
                                       queryVector={"float32": unit[1]})["vectors"],
        lambda vs: [v["key"] for v in vs] == ["second"], timeout_s=60.0,
        description="the second vector to be queryable")
    assert [v["key"] for v in nearest] == ["second"], nearest

    s3t = _client(ctx, "s3tables", _PRIMARY)
    table_bucket = s3t.get_table_bucket(tableBucketARN=tables_out["TableBucketArn"])
    assert table_bucket["name"] == tables_out["TableBucketName"], table_bucket
    namespaces = s3t.list_namespaces(tableBucketARN=tables_out["TableBucketArn"])["namespaces"]
    assert namespaces == [], f"the new table bucket holds namespaces {namespaces!r}"


def _assert_data_store(ctx, state, out) -> None:
    """The private MySQL instance is available in its VPC with its secret; the table persists."""
    ddb = _client(ctx, "dynamodb", _PRIMARY)
    item_id = ctx.unique_name("row-")
    ddb.put_item(TableName=out["DynamoDBTableName"], Item={"id": {"S": item_id}})
    got = ddb.get_item(TableName=out["DynamoDBTableName"], Key={"id": {"S": item_id}},
                       ConsistentRead=True)
    assert got.get("Item") == {"id": {"S": item_id}}, got

    rds = _client(ctx, "rds", _PRIMARY)
    identifier = out["RDSDBInstanceIdentifier"]
    instance = _poll_until(
        ctx, lambda: rds.describe_db_instances(DBInstanceIdentifier=identifier)["DBInstances"][0],
        lambda i: i["DBInstanceStatus"] == "available", timeout_s=900.0,
        description=f"database instance {identifier} to be available")
    assert instance["DBInstanceStatus"] == "available", instance["DBInstanceStatus"]
    facts = (instance["Engine"], instance["EngineVersion"].split(".")[:2],
             instance["DBInstanceClass"], instance["AllocatedStorage"], instance["StorageType"],
             instance["DBName"], instance["PubliclyAccessible"], instance["MultiAZ"],
             instance["DBSubnetGroup"]["VpcId"], instance["Endpoint"]["Address"])
    assert facts == ("mysql", ["8", "0"], "db.t3.micro", 20, "gp2", "MyDatabase", False, False,
                     out["VpcId"], out["RDSEndpoint"]), f"the instance is {facts!r}"
    secret_arn = _physical_ids(state, "DataStore", "AWS::SecretsManager::Secret")[0]
    secret = json.loads(_client(ctx, "secretsmanager", _PRIMARY).get_secret_value(
        SecretId=secret_arn)[
        "SecretString"])
    attached = {k: secret.get(k) for k in ("engine", "host", "port", "username")}
    assert attached == {"engine": "mysql", "host": out["RDSEndpoint"], "port": instance["Endpoint"]["Port"],
                        "username": "admin"}, (
        f"the attached secret's connection fields are {attached!r}"
    )


def _assert_table_streams_to_kinesis(ctx, out, region: str) -> None:
    """An item put into the streamed table reaches its Kinesis stream; the policy names the user."""
    ddb = _client(ctx, "dynamodb", region)
    kinesis = _client(ctx, "kinesis", region)
    table = out["DynamoDBTableWithStream"]
    stream = kinesis.describe_stream_summary(StreamName=out["KinesisStreamName"])[
        "StreamDescriptionSummary"]
    destinations = _poll_until(
        ctx, lambda: ddb.describe_kinesis_streaming_destination(TableName=table)[
            "KinesisDataStreamDestinations"],
        lambda ds: [d["DestinationStatus"] for d in ds] == ["ACTIVE"], timeout_s=300.0,
        description=f"the Kinesis destination of {table} to be active")
    assert [(d["StreamArn"], d["DestinationStatus"]) for d in destinations] == [
        (stream["StreamARN"], "ACTIVE")], destinations
    billing = ddb.describe_table(TableName=table)["Table"]
    assert billing.get("BillingModeSummary", {}).get("BillingMode", "PROVISIONED") == out[
        "ProvisionedBillingMode"], billing.get("BillingModeSummary")

    shards = kinesis.list_shards(StreamName=out["KinesisStreamName"])["Shards"]
    iterators = {
        s["ShardId"]: kinesis.get_shard_iterator(
            StreamName=out["KinesisStreamName"], ShardId=s["ShardId"],
            ShardIteratorType="TRIM_HORIZON")["ShardIterator"]
        for s in shards
    }
    marker = ctx.unique_name("evt-")
    ddb.put_item(TableName=table, Item={"id": {"S": marker}, "kind": {"S": "streamed"}})

    def find() -> dict | None:
        for shard, iterator in list(iterators.items()):
            page = kinesis.get_records(ShardIterator=iterator, Limit=1000)
            iterators[shard] = page["NextShardIterator"]
            for record in page["Records"]:
                body = json.loads(record["Data"])
                if body.get("dynamodb", {}).get("Keys", {}).get("id", {}).get("S") == marker:
                    return body
        return None

    record = _poll_until(ctx, find, bool, timeout_s=180.0,
                         description=f"the {marker} change record in {out['KinesisStreamName']}")
    assert record, f"no record for item {marker!r} reached stream {out['KinesisStreamName']!r}"
    assert (record["eventName"], record["tableName"]) == ("INSERT", table), record
    assert record["dynamodb"]["NewImage"] == {"id": {"S": marker}, "kind": {"S": "streamed"}}, (
        record["dynamodb"]
    )

    user_arn = _client(ctx, "iam", _PRIMARY).get_user(UserName=out["DDBUser"])["User"]["Arn"]
    policy = json.loads(ddb.get_resource_policy(ResourceArn=ddb.describe_table(
        TableName=out["DynamoDBTableTableWithPolicy"])["Table"]["TableArn"])["Policy"])
    principals = [st["Principal"] for st in policy["Statement"]]
    assert principals == [{"AWS": user_arn}], f"the table policy's principals are {principals!r}"


def _assert_cluster_capacity_and_service(ctx, out) -> None:
    """Both capacity-provider instances register, and the Fargate service runs its task."""
    ecs = _client(ctx, "ecs", _PRIMARY)
    cluster = _poll_until(
        ctx, lambda: ecs.describe_clusters(clusters=[out["ClusterName"]])["clusters"][0],
        lambda c: c["registeredContainerInstancesCount"] == int(
            out["AutoScalingGroupDesiredCapacity"]),
        timeout_s=600.0, description="the capacity provider's instances to register")
    assert cluster["registeredContainerInstancesCount"] == 2, cluster
    assert cluster["capacityProviders"] == [out["CapacityProviderName"]], cluster
    service = _poll_until(
        ctx, lambda: ecs.describe_services(cluster=out["ClusterName"],
                                           services=[out["FargateServiceName"]])["services"][0],
        lambda s: s["runningCount"] == s["desiredCount"] == 1, timeout_s=600.0,
        description=f"service {out['FargateServiceName']} to run its task")
    assert (service["launchType"], service["runningCount"], service["desiredCount"]) == (
        "FARGATE", 1, 1), service
    network = service["networkConfiguration"]["awsvpcConfiguration"]
    assert network["assignPublicIp"] == "DISABLED", network
    task_definition = ecs.describe_task_definition(taskDefinition=out["NormalTaskDefinitionARN"])[
        "taskDefinition"]
    containers = [(c["name"], c["image"]) for c in task_definition["containerDefinitions"]]
    assert containers == [(out["NormalContainerName"], "public.ecr.aws/nginx/nginx:1.30")], (
        containers
    )


def _assert_topic_fans_out(ctx, out, region: str) -> None:
    """One message published to the topic reaches both subscribed queues."""
    sns = _client(ctx, "sns", region)
    sqs = _client(ctx, "sqs", region)
    queues = [out["QueueUrl"], out["SecondQueueUrl"]]
    subscribed = sorted(s["Endpoint"] for s in sns.list_subscriptions_by_topic(
        TopicArn=out["Topic1Name"])["Subscriptions"] if s["Protocol"] == "sqs")
    assert subscribed == sorted([out["QueueName"], out["SecondQueueName"]]), subscribed
    marker = ctx.unique_name("update-")
    sns.publish(TopicArn=out["Topic1Name"], Message=marker)
    for url in queues:
        def receive(url=url) -> list[dict]:
            messages = sqs.receive_message(QueueUrl=url, WaitTimeSeconds=5,
                                           MaxNumberOfMessages=10).get("Messages", [])
            return [json.loads(m["Body"]) for m in messages]

        bodies = _poll_until(ctx, receive, bool, timeout_s=120.0,
                             description=f"the published message on {url}")
        assert [(b["TopicArn"], b["Message"]) for b in bodies] == [(out["Topic1Name"], marker)], (
            f"queue {url!r} received {bodies!r}"
        )


def _assert_managed_nodes(ctx, out) -> None:
    """The Ubuntu and Windows nodes come online in SSM, and a command runs on one of them."""
    ec2 = _client(ctx, "ec2", _PRIMARY)
    ssm = _client(ctx, "ssm", _PRIMARY)
    instance_ids = out["AllEC2InstanceIds"].split(", ")
    assert len(instance_ids) == int(out["NumberOfManagedNodes"]) == 6, out
    running = _poll_until(
        ctx, lambda: [i["State"]["Name"] for r in ec2.describe_instances(
            InstanceIds=instance_ids)["Reservations"] for i in r["Instances"]],
        lambda states: states == ["running"] * 6, timeout_s=600.0,
        description="the six managed nodes to run")
    assert running == ["running"] * 6, f"the managed nodes are {running!r}"
    platforms = {out["FirstUbuntuNode"]: "Linux", out["SecondUbuntuNode"]: "Linux",
                 out["FirstSSMWindowsNode"]: "Windows", out["SecondSSMWindowsNode"]: "Windows"}

    def online() -> dict[str, str]:
        nodes = ssm.describe_instance_information(Filters=[
            {"Key": "InstanceIds", "Values": list(platforms)}])["InstanceInformationList"]
        return {n["InstanceId"]: n["PlatformType"] for n in nodes if n["PingStatus"] == "Online"}

    got = _poll_until(ctx, online, lambda g: g == platforms, timeout_s=1200.0,
                      description="the Ubuntu and Windows nodes to come online in SSM")
    assert got == platforms, f"the nodes online in SSM are {got!r}, expected {platforms!r}"

    marker = ctx.unique_name("ran-")
    command_id = ssm.send_command(InstanceIds=[out["FirstUbuntuNode"]],
                                  DocumentName="AWS-RunShellScript",
                                  Parameters={"commands": [f"echo {marker}"]})["Command"][
        "CommandId"]

    def invocation() -> dict:
        try:
            return ssm.get_command_invocation(CommandId=command_id,
                                              InstanceId=out["FirstUbuntuNode"])
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "InvocationDoesNotExist":
                return {"Status": "Pending"}
            raise

    result = _poll_until(
        ctx, invocation,
        lambda r: r["Status"] in ("Success", "Failed", "Cancelled", "TimedOut"),
        timeout_s=300.0, description=f"command {command_id}")
    assert (result["Status"], result.get("StandardOutputContent")) == ("Success", f"{marker}\n"), (
        f"the command ended {result['Status']!r} with output "
        f"{result.get('StandardOutputContent')!r}"
    )


def _assert_web_acl(ctx, out) -> None:
    """The web ACL allows by default, blocks by IP rate, and tracks no address yet."""
    waf = _client(ctx, "wafv2", _PRIMARY)
    acl = waf.get_web_acl(Name=out["WebAclName"], Scope="REGIONAL", Id=out["WebAclId"])["WebACL"]
    assert acl["ARN"] == out["WebAclArn"] and acl["DefaultAction"] == {"Allow": {}}, acl
    rules = [(r["Name"], r["Priority"], r["Statement"]["RateBasedStatement"]["Limit"],
              r["Statement"]["RateBasedStatement"]["AggregateKeyType"], list(r["Action"]))
             for r in acl["Rules"]]
    assert rules == [(out["RuleName"], int(out["RulePriority"]), int(out["RuleRateLimit"]), "IP",
                      ["Block"])], rules
    keys = waf.get_rate_based_statement_managed_keys(
        Scope="REGIONAL", WebACLName=out["WebAclName"], WebACLId=out["WebAclId"],
        RuleName=out["RuleName"])
    assert keys["ManagedKeysIPV4"]["Addresses"] == [], keys["ManagedKeysIPV4"]


def _assert_owned_resources_gone(ctx, outputs) -> None:
    """A sample of what the stacks owned in both regions, each answering not-found after destroy."""
    probes = [
        ("named bucket", lambda: _client(ctx, "s3", _PRIMARY).head_bucket(
            Bucket=outputs["MonitoredBuckets"]["S3BucketWithAlarm"]), ("404",)),
        ("work item table", lambda: _client(ctx, "dynamodb", _PRIMARY).describe_table(
            TableName=outputs["WorkTable"]["TableName"]), ("ResourceNotFoundException",)),
        ("database instance", lambda: _client(ctx, "rds", _PRIMARY).describe_db_instances(
            DBInstanceIdentifier=outputs["DataStore"]["RDSDBInstanceIdentifier"]),
         ("DBInstanceNotFound",)),
        ("hosted zone", lambda: _client(ctx, "route53", _PRIMARY).get_hosted_zone(
            Id=outputs["Dns"]["HostedZoneId"]), ("NoSuchHostedZone",)),
        ("vector bucket", lambda: _client(ctx, "s3vectors", _PRIMARY).get_vector_bucket(
            vectorBucketName=outputs["VectorBucket"]["VectorBucketName"]),
         ("NotFoundException",)),
        ("analytics database", lambda: _client(ctx, "glue", _PRIMARY).get_database(
            Name=outputs["AthenaWorkgroup"]["DatabaseName"]), ("EntityNotFoundException",)),
        ("web ACL", lambda: _client(ctx, "wafv2", _PRIMARY).get_web_acl(
            Name=outputs["WebAcl"]["WebAclName"], Scope="REGIONAL",
            Id=outputs["WebAcl"]["WebAclId"]), ("WAFNonexistentItemException",)),
        ("secondary-region table user", lambda: _client(ctx, "iam", _PRIMARY).get_user(
            UserName=outputs["StreamTablesPeer"]["DDBUser"]), ("NoSuchEntity",)),
        ("secondary-region stream", lambda: _client(
            ctx, "kinesis", _SECONDARY).describe_stream_summary(
            StreamName=outputs["StreamTablesPeer"]["KinesisStreamName"]),
         ("ResourceNotFoundException",)),
        ("secondary-region queue", lambda: _client(ctx, "sqs", _SECONDARY).get_queue_attributes(
            QueueUrl=outputs["Fanout"]["QueueUrl"]),
         ("AWS.SimpleQueueService.NonExistentQueue", "QueueDoesNotExist")),
    ]
    for label, probe, codes in probes:
        code, _ = _error(f"{label} probe", probe)
        assert code in codes, f"after destroy, the {label} answered {code!r}, expected {codes!r}"
    missing = _client(ctx, "codebuild", _PRIMARY).batch_get_projects(
        names=[outputs["CodeBuild"]["ProjectName"]])
    assert (missing["projects"], missing["projectsNotFound"]) == (
        [], [outputs["CodeBuild"]["ProjectName"]]), missing


def _assert_retained_resources_remain(ctx, state) -> None:
    """The task log group and the API Gateway CloudWatch role outlive the destroy, as retained."""
    groups = _physical_ids(state, "Ecs", "AWS::Logs::LogGroup", _TASK_LOG_GROUP_LOGICAL_ID)
    assert len(groups) == 1, f"the Ecs stack recorded task log groups {groups!r}"
    found = _client(ctx, "logs", _PRIMARY).describe_log_groups(
        logGroupNamePrefix=groups[0])["logGroups"]
    assert [g["logGroupName"] for g in found] == groups, (
        f"the task log group {groups[0]!r} is created with a Retain policy and must outlive "
        f"`cdk destroy`; describe_log_groups found {found!r}"
    )
    retained = state["cloudwatch_role"]
    trust = _client(ctx, "iam", _PRIMARY).get_role(RoleName=retained)["Role"][
        "AssumeRolePolicyDocument"]
    principals = [st.get("Principal", {}).get("Service") for st in trust["Statement"]]
    assert principals == ["apigateway.amazonaws.com"], (
        f"the API Gateway CloudWatch role {retained!r} is created with a Retain policy and must "
        f"outlive `cdk destroy` trusted by API Gateway; its trust principals are {principals!r}"
    )


def _client(ctx, service: str, region: str):
    """A client pinned to one of the estate's regions, whatever region the run itself is in."""
    return ctx.client(service, region=region)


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


def _sles_image(ctx) -> str:
    """The newest Amazon-owned x86_64 SLES 16.0 image: the answer to the app's image lookup."""
    images = _client(ctx, "ec2", _PRIMARY).describe_images(Owners=["amazon"], Filters=[
        {"Name": "name", "Values": ["suse-sles-16-0-*"]},
        {"Name": "architecture", "Values": ["x86_64"]},
        {"Name": "state", "Values": ["available"]},
    ])["Images"]
    assert images, "no Amazon-owned x86_64 suse-sles-16-0-* image is available in the region"
    return max(images, key=lambda i: i["CreationDate"])["ImageId"]


def _physical_ids(state, part: str, resource_type: str, logical_prefix: str = "") -> list[str]:
    """The recorded physical ids of `resource_type` in the stack `part`, by logical-id prefix."""
    return [pid for rtype, pid, lid in state["resources"].get(part, [])
            if rtype == resource_type and lid.startswith(logical_prefix)]


def _record_resources(ctx, state) -> None:
    """Record every stack's (type, physical id, logical id), merged so a deleted stack keeps it.

    A stack is read by its id once known, which still lists a deleted stack's resources.
    """
    ids = state.setdefault("stack_ids", {})
    for part, name in state["stacks"].items():
        cfn = _client(ctx, "cloudformation", state["regions"][part])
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
    """`cdk bootstrap` both regions for one per-run qualifier, in a scratch cwd of its own."""
    ctx.verify_account_safety()
    scratch = Path(tempfile.mkdtemp(prefix="sim2real-ds-boot-"))
    ctx.on_cleanup(lambda: shutil.rmtree(scratch, ignore_errors=True))
    command = [
        "cdk", "bootstrap",
        *(f"aws://{state['account']}/{region}" for region in state["bootstrap_regions"]),
        "--qualifier", state["qualifier"],
        "--toolkit-stack-name", state["toolkit"],
        "--bootstrap-kms-key-id", "AWS_MANAGED_KEY",
        # The staging buckets' names do not carry the sim2real prefix, so tag them via the stack.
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
        result = subprocess.run(cmd, cwd=cwd, env=ctx.subprocess_env(), capture_output=True,
                                text=True, timeout=_budget_s(ctx, timeout_s))
    except subprocess.TimeoutExpired:
        _raise_if_budget_spent(ctx, what)
        raise
    assert result.returncode == 0, (
        f"{what} exited {result.returncode}, expected 0; output tail: "
        f"{(result.stdout + result.stderr)[-1500:]!r}"
    )


def _delete_stacks_and_wait(ctx, state, parts: list[str], timeout_s: float,
                            before_retry=None) -> None:
    """Delete every stack in *parts* at once, each in its region, and poll all of them to gone.

    A stack that reaches DELETE_FAILED is deleted once more, after ``before_retry(part)``, once
    the others settle; raises naming every stack still not gone.
    """
    # One deadline for both passes, so a retry never outlasts the budget it was given.
    deadline = time.monotonic() + timeout_s
    failed = _delete_and_settle(ctx, state, parts, deadline)
    if failed and before_retry is not None:
        for part in failed:
            before_retry(part)
        failed = _delete_and_settle(ctx, state, failed, deadline)
    if failed:
        raise AssertionError(
            f"stacks {[state['stacks'][p] for p in failed]!r} were not deleted during teardown")


def _delete_and_settle(ctx, state, parts: list[str], deadline: float) -> list[str]:
    """Delete *parts* and wait, until `deadline`, for each to be gone or DELETE_FAILED.

    Returns the ones not gone.
    """
    def cfn(part):
        return _client(ctx, "cloudformation", state["regions"][part])

    pending = []
    for part in parts:
        try:
            cfn(part).delete_stack(StackName=state["stacks"][part])
            pending.append(part)
        except ClientError as exc:
            if not _stack_missing(exc):
                raise
    failed: list[str] = []
    while pending and time.monotonic() <= deadline:
        for part in list(pending):
            try:
                status = cfn(part).describe_stacks(StackName=state["stacks"][part])["Stacks"][0][
                    "StackStatus"]
            except ClientError as exc:
                if not _stack_missing(exc):
                    raise
                status = "DELETE_COMPLETE"
            if status in ("DELETE_COMPLETE", "DELETE_FAILED"):
                pending.remove(part)
                if status == "DELETE_FAILED":
                    failed.append(part)
        if pending:
            time.sleep(_POLL_S)
    return failed + pending


def _empty_and_delete_bucket(ctx, bucket: str, *, region: str | None = None,
                             delete: bool = True) -> None:
    """Purge every version and delete marker, then (unless told not to) the bucket."""
    s3 = _client(ctx, "s3", region or _PRIMARY)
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


def _unprotect_instances(ctx, state, part: str) -> None:
    """Lift scale-in protection from every instance of the part's Auto Scaling groups."""
    autoscaling = _client(ctx, "autoscaling", state["regions"][part])
    for group in _physical_ids(state, part, "AWS::AutoScaling::AutoScalingGroup"):
        found = autoscaling.describe_auto_scaling_groups(AutoScalingGroupNames=[group])[
            "AutoScalingGroups"]
        ids = [i["InstanceId"] for g in found for i in g["Instances"]]
        if ids:
            autoscaling.set_instance_protection(InstanceIds=ids, AutoScalingGroupName=group,
                                                ProtectedFromScaleIn=False)


def _reap_log_group(logs, name: str, *, reads: int = 3, budget_s: float = 180.0) -> None:
    """Delete log group `name` until `reads` consecutive reads find it absent."""
    _reap_log_groups(logs, {name}, reads=reads, budget_s=budget_s)


def _reap_log_groups(logs, names: set[str], *, reads: int = 3, budget_s: float = 180.0) -> None:
    """Delete every log group in `names` until `reads` consecutive listings find none of them."""
    if not names:
        return
    prefix = os.path.commonprefix(sorted(names))
    deadline = time.monotonic() + budget_s
    absent = 0
    while absent < reads:
        present = [
            g["logGroupName"]
            # Names with no common prefix are listed whole; an empty prefix is refused.
            for page in logs.get_paginator("describe_log_groups").paginate(
                **({"logGroupNamePrefix": prefix} if prefix else {}))
            for g in page["logGroups"] if g["logGroupName"] in names
        ]
        if present:
            absent = 0
            for name in present:
                try:
                    logs.delete_log_group(logGroupName=name)
                except ClientError as exc:
                    if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                        raise
        else:
            absent += 1
        if absent < reads:
            # Past the deadline only a group still listed is residue; absent reads just finish.
            if present and time.monotonic() > deadline:
                raise AssertionError(f"log groups {sorted(present)!r} still present after "
                                     f"{budget_s}s")
            time.sleep(_POLL_S)


def _delete_secret(ctx, arn: str, region: str) -> None:
    """Delete a secret the stack left scheduled for deletion, without a recovery window."""
    try:
        _client(ctx, "secretsmanager", region).delete_secret(
            SecretId=arn, ForceDeleteWithoutRecovery=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _find_cloudwatch_role(state) -> None:
    """Name the retained CloudWatch role by the stack's recorded logical id, never the setting."""
    roles = _physical_ids(state, "WebSummary", "AWS::IAM::Role", _CLOUDWATCH_ROLE_LOGICAL_ID)
    assert len(roles) <= 1, f"more than one {_CLOUDWATCH_ROLE_LOGICAL_ID}* role: {roles!r}"
    if roles:
        state["cloudwatch_role"] = roles[0]


def _restore_cloudwatch_role(ctx, state) -> None:
    """Set API Gateway's account CloudWatch role back to its prior value; "" clears it."""
    apigw = ctx.client("apigateway", region=_PRIMARY)
    prior = state["prior_cloudwatch_role"]
    apigw.update_account(patchOperations=[
        {"op": "replace", "path": "/cloudwatchRoleArn", "value": prior}])
    current = apigw.get_account().get("cloudwatchRoleArn", "")
    assert current == prior, (
        f"API Gateway's account CloudWatch role is {current!r} after restoring {prior!r}"
    )


def _delete_role(ctx, name: str) -> None:
    """Detach and drop a role's policies, then the role; tolerates only not-found."""
    iam = _client(ctx, "iam", _PRIMARY)
    try:
        for page in iam.get_paginator("list_attached_role_policies").paginate(RoleName=name):
            for policy in page["AttachedPolicies"]:
                iam.detach_role_policy(RoleName=name, PolicyArn=policy["PolicyArn"])
        for page in iam.get_paginator("list_role_policies").paginate(RoleName=name):
            for policy in page["PolicyNames"]:
                iam.delete_role_policy(RoleName=name, PolicyName=policy)
        iam.delete_role(RoleName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise


def _staging_bucket(state, region: str) -> str:
    return f"cdk-{state['qualifier']}-assets-{state['account']}-{region}"


def _bootstrap_remnants(ctx, state) -> list[str]:
    """What bootstrap left behind in each region, by exact name. Never a prefix sweep."""
    qualifier, account = state["qualifier"], state["account"]
    remaining: list[str] = []
    for region in state["bootstrap_regions"]:
        try:
            status = _client(ctx, "cloudformation", region).describe_stacks(
                StackName=state["toolkit"])["Stacks"][0]["StackStatus"]
            if status != "DELETE_COMPLETE":
                remaining.append(f"toolkit stack {state['toolkit']} in {region}: {status}")
        except ClientError as exc:
            if not _stack_missing(exc):
                raise
        try:
            _client(ctx, "s3", region).head_bucket(Bucket=_staging_bucket(state, region))
            remaining.append(f"staging bucket {_staging_bucket(state, region)}")
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in ("NoSuchBucket", "404"):
                raise
        try:
            _client(ctx, "ssm", region).get_parameter(Name=f"/cdk-bootstrap/{qualifier}/version")
            remaining.append(f"bootstrap version parameter in {region}")
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ParameterNotFound":
                raise
        repository = f"cdk-{qualifier}-container-assets-{account}-{region}"
        try:
            _client(ctx, "ecr", region).describe_repositories(repositoryNames=[repository])
            remaining.append(f"container assets repository {repository}")
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "RepositoryNotFoundException":
                raise
    iam = _client(ctx, "iam", _PRIMARY)
    roles = [role["RoleName"] for page in iam.get_paginator("list_roles").paginate()
             for role in page["Roles"] if role["RoleName"].startswith(f"cdk-{qualifier}-")]
    if roles:
        remaining.append(f"bootstrap roles {roles!r}")
    return remaining


def _delete_task_definition(ctx, arn: str) -> None:
    """Delete one deregistered task definition revision; raises on any reported failure."""
    failures = _client(ctx, "ecs", _PRIMARY).delete_task_definitions(
        taskDefinitions=[arn]).get("failures", [])
    if failures:
        raise AssertionError(f"DeleteTaskDefinitions refused {arn}: {failures!r}")


def _teardown(ctx, state) -> None:
    """Delete every app stack in both regions, what they retain or leave behind, then bootstrap.

    Every step runs; each failure is collected and the teardown raises naming all of them.
    """
    end = time.monotonic() + _TEARDOWN_S

    def left(reserve: float = 0.0) -> float:
        return max(1.0, end - reserve - time.monotonic())

    errors: list[str] = []
    for label, fn in _teardown_steps(ctx, state, left):
        try:
            fn()
        except Exception as exc:  # noqa: BLE001 — collected and raised below, never swallowed
            errors.append(f"{label}: {exc!r}")
    if errors:
        raise AssertionError("teardown left residue: " + "; ".join(errors))


def _teardown_steps(ctx, state, left) -> list[tuple[str, Any]]:
    """The teardown's steps in order; each reads the state the steps before it left."""
    stacks, regions = state["stacks"], state["regions"]

    def before_retry(part: str) -> None:
        # A bucket refilled after its auto-delete handler ran fails the stack's delete, and a
        # scale-in-protected instance holds its Auto Scaling group.
        for bucket in _physical_ids(state, part, "AWS::S3::Bucket"):
            _empty_and_delete_bucket(ctx, bucket, region=regions[part], delete=False)
        _unprotect_instances(ctx, state, part)

    def delete_apps() -> None:
        _unprotect_instances(ctx, state, "Ecs")
        _delete_stacks_and_wait(ctx, state, list(stacks), left(_AFTER_STACKS_S), before_retry)
        state["apps_gone"] = True

    def retained_role() -> None:
        _find_cloudwatch_role(state)
        if state["cloudwatch_role"]:
            _delete_role(ctx, state["cloudwatch_role"])

    def secrets() -> None:
        for part in stacks:
            for arn in _physical_ids(state, part, "AWS::SecretsManager::Secret"):
                _delete_secret(ctx, arn, regions[part])

    def task_definitions() -> None:
        # Deleting a stack only deregisters its task definitions; INACTIVE revisions stay listed.
        for arn in _physical_ids(state, "Ecs", "AWS::ECS::TaskDefinition"):
            _delete_task_definition(ctx, arn)

    def log_groups(region: str) -> None:
        # Function and build log groups are the services' own; the task log group is retained.
        names = {f"/aws/lambda/{fn}" for part in stacks if regions[part] == region
                 for fn in _physical_ids(state, part, "AWS::Lambda::Function")}
        names |= {g for part in stacks if regions[part] == region
                  for g in _physical_ids(state, part, "AWS::Logs::LogGroup")}
        if region == _PRIMARY:
            names |= {f"/aws/codebuild/{project}" for project in _physical_ids(
                state, "CodeBuild", "AWS::CodeBuild::Project")}
        # Never below the time its three absent reads take, so a gone group is not residue.
        _reap_log_groups(_client(ctx, "logs", region), names,
                         budget_s=max(10.0, min(180.0, left(120.0))))

    def bootstrap() -> None:
        # A leftover app stack still needs the toolkit's cfn-exec role to be deleted later.
        assert state.get("apps_gone"), (
            f"staging buckets and toolkit stacks {state['toolkit']} kept: an app stack was not "
            f"deleted"
        )
        for region in state["bootstrap_regions"]:
            _empty_and_delete_bucket(ctx, _staging_bucket(state, region), region=region)
        toolkits = {f"toolkit:{region}": region for region in state["bootstrap_regions"]}
        _delete_stacks_and_wait(
            ctx, {"stacks": dict.fromkeys(toolkits, state["toolkit"]), "regions": toolkits},
            list(toolkits), min(900.0, left()))

    def remnants() -> None:
        remaining = _bootstrap_remnants(ctx, state)
        assert not remaining, f"bootstrap remnants still present: {remaining!r}"

    return [
        ("stack resource inventory", lambda: _record_resources(ctx, state)),
        ("API Gateway account CloudWatch role lookup", lambda: _find_cloudwatch_role(state)),
        # The account-wide setting first, so a teardown cut short by its deadline has done it.
        ("API Gateway account CloudWatch role setting",
         lambda: _restore_cloudwatch_role(ctx, state)),
        (f"app stacks {sorted(stacks.values())}", delete_apps),
        # A stack a timed-out deploy kept creating may hold resources the first inventory missed.
        ("stack resource inventory after delete", lambda: _record_resources(ctx, state)),
        # That stack may also have set the account role after the first restore; restoring again
        # after the stacks' delete keeps the account from naming the role deleted below.
        ("API Gateway account CloudWatch role setting after delete",
         lambda: _restore_cloudwatch_role(ctx, state)),
        ("retained API Gateway CloudWatch role", retained_role),
        ("secrets", secrets),
        ("task definitions", task_definitions),
        *((f"log groups in {region}", lambda region=region: log_groups(region))
          for region in state["bootstrap_regions"]),
        (f"bootstrap {state['toolkit']}", bootstrap),
        ("bootstrap remnant probe", remnants),
    ]


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
