#!/usr/bin/env python3
"""A thirty-stack data and storage estate across two regions.

Athena, CodeBuild, DynamoDB, EC2 flow logs, ECS, Route 53, S3 (buckets, vector and table buckets),
RDS, WAF and SSM-managed instances in the primary region; a Kinesis-streamed table pair and an
SNS-to-SQS fan-out in the peer region. Nothing is reachable from outside the account: the REST API
has no deployment, the hosted zone is private, every security group admits only its VPC, and the
instances, tasks and database sit in private subnets without public IPs.

Context:
  account, region -- the environment; region is the primary region
  peer_region     -- the second region
  prefix          -- stack names are "<prefix>-<Part>"; every fixed physical name starts with it
  qualifier       -- bootstrap qualifier (the custom-resource handlers and deployments are assets)
  azs, peer_azs   -- comma-separated availability zones of each region, the VPC zone lookup's answer
  sles_ami        -- the newest Amazon-owned x86_64 SLES 16.0 image in the primary region
"""
import json
import time
from datetime import UTC, datetime

import aws_cdk as cdk
from aws_cdk import Duration, RemovalPolicy
from aws_cdk import aws_apigateway as apigateway
from aws_cdk import aws_athena as athena
from aws_cdk import aws_autoscaling as autoscaling
from aws_cdk import aws_cloudwatch as cloudwatch
from aws_cdk import aws_codebuild as codebuild
from aws_cdk import aws_dynamodb as dynamodb
from aws_cdk import aws_ec2 as ec2
from aws_cdk import aws_ecs as ecs
from aws_cdk import aws_glue as glue
from aws_cdk import aws_iam as iam
from aws_cdk import aws_kinesis as kinesis
from aws_cdk import aws_lambda as lambda_
from aws_cdk import aws_logs as logs
from aws_cdk import aws_rds as rds
from aws_cdk import aws_route53 as route53
from aws_cdk import aws_s3 as s3
from aws_cdk import aws_s3_deployment as s3deploy
from aws_cdk import aws_s3tables as s3tables
from aws_cdk import aws_sns as sns
from aws_cdk import aws_sns_subscriptions as subscriptions
from aws_cdk import aws_sqs as sqs
from aws_cdk import aws_wafv2 as wafv2
from aws_cdk import custom_resources as cr

_AUTO_DELETE_PROVIDER = "Custom::S3AutoDeleteObjectsCustomResourceProvider"


def export(stack: cdk.Stack, name: str, value: str, description: str | None = None) -> None:
    """An output exported as "<stack name>-<name>"."""
    cdk.CfnOutput(stack, name, value=value, export_name=f"{stack.stack_name}-{name}",
                  description=description)


def _bucket(scope, construct_id: str, **kwargs) -> s3.Bucket:
    """A versioned, private, SSE-S3, TLS-only bucket deleted with its objects."""
    defaults = {
        "versioned": True,
        "auto_delete_objects": True,
        "removal_policy": RemovalPolicy.DESTROY,
        "encryption": s3.BucketEncryption.S3_MANAGED,
        "block_public_access": s3.BlockPublicAccess.BLOCK_ALL,
        "enforce_ssl": True,
    }
    return s3.Bucket(scope, construct_id, **{**defaults, **kwargs})


def _grant_auto_delete(stack: cdk.Stack, *buckets: s3.IBucket) -> None:
    """Identity-based grants for the auto-delete handler on fixed-name buckets.

    Emptying them then never depends on each bucket policy still naming the handler's role.
    """
    provider = stack.node.try_find_child(_AUTO_DELETE_PROVIDER)
    if provider is None:
        return
    resources = [arn for b in buckets for arn in (b.bucket_arn, f"{b.bucket_arn}/*")]
    provider.add_to_role_policy({
        "Effect": "Allow",
        "Action": ["s3:GetBucket*", "s3:List*", "s3:DeleteObject*", "s3:PutBucketPolicy"],
        "Resource": resources,
    })


def _batch_write(scope, construct_id: str, table: dynamodb.ITable, items: list[dict],
                 physical_id: str) -> cr.AwsCustomResource:
    """Write `items` into `table` once, at create, with one BatchWriteItem call."""
    return cr.AwsCustomResource(
        scope, construct_id,
        on_create=cr.AwsSdkCall(
            service="DynamoDB",
            action="batchWriteItem",
            parameters={"RequestItems": {
                table.table_name: [{"PutRequest": {"Item": item}} for item in items],
            }},
            physical_resource_id=cr.PhysicalResourceId.of(physical_id),
        ),
        policy=cr.AwsCustomResourcePolicy.from_sdk_calls(resources=[table.table_arn]),
    )


def _vpc(scope, construct_id: str, azs: list[str], **kwargs) -> ec2.Vpc:
    return ec2.Vpc(scope, construct_id, availability_zones=azs[:2], **kwargs)


class AppRolesStack(cdk.Stack):
    def __init__(self, scope, construct_id, *, prefix: str, **kwargs):
        super().__init__(scope, construct_id, **kwargs)
        account_id = self.account

        vectors_read_only = iam.ManagedPolicy(
            self, "S3VectorsReadOnlyAccess",
            managed_policy_name=f"{prefix}-s3vectors-ro",
            description="Read-only access to S3 Vectors operations",
            statements=[
                iam.PolicyStatement(
                    sid="AllowS3VectorsReadOnlyAccess",
                    effect=iam.Effect.ALLOW,
                    actions=[
                        "s3vectors:ListVectors",
                        "s3vectors:GetVectors",
                        "s3vectors:GetIndex",
                        "s3vectors:GetVectorBucket",
                        "s3vectors:GetVectorBucketPolicy",
                        "s3vectors:ListIndexes",
                        "s3vectors:ListTagsForResource",
                        "s3vectors:ListVectorBuckets",
                        "s3vectors:QueryVectors",
                    ],
                    resources=["*"],
                ),
            ],
        )

        readonly_role = iam.Role(
            self, "ApplicationReadOnlyRole",
            role_name=f"{prefix}-app-readonly",
            assumed_by=iam.AccountPrincipal(account_id),
            managed_policies=[
                iam.ManagedPolicy.from_aws_managed_policy_name("ReadOnlyAccess"),
                iam.ManagedPolicy.from_aws_managed_policy_name("AmazonS3TablesReadOnlyAccess"),
                vectors_read_only,
            ],
        )
        # The administrative role reads; it never holds write or administrator access.
        admin_role = iam.Role(
            self, "ApplicationAdminRole",
            role_name=f"{prefix}-app-admin",
            assumed_by=iam.AccountPrincipal(account_id),
            managed_policies=[
                iam.ManagedPolicy.from_aws_managed_policy_name("ReadOnlyAccess"),
            ],
        )
        # Bedrock's service role: nothing in the estate invokes a model, so it holds no policy.
        bedrock_role = iam.Role(
            self, "BedrockServiceAccessRole",
            role_name=f"{prefix}-bedrock-access",
            assumed_by=iam.ServicePrincipal("bedrock.amazonaws.com"),
        )
        export(self, "ReadOnlyRoleName", readonly_role.role_name)
        export(self, "AdminRoleName", admin_role.role_name)
        export(self, "BedrockRoleName", bedrock_role.role_name)
        export(self, "VectorsPolicyName", vectors_read_only.managed_policy_name)


class AthenaTableStack(cdk.Stack):
    """A data bucket, a Glue database and a text table over the bucket's data/ prefix."""

    def __init__(self, scope, construct_id, *, prefix: str, **kwargs):
        super().__init__(scope, construct_id, **kwargs)
        catalog = prefix.replace("-", "_")
        bucket = _bucket(self, "AthenaDataBucket")
        database = glue.CfnDatabase(
            self, "GlueDatabase",
            catalog_id=self.account,
            database_input=glue.CfnDatabase.DatabaseInputProperty(name=f"{catalog}_events_db"),
        )
        table = glue.CfnTable(
            self, "AthenaTable",
            catalog_id=self.account,
            database_name=database.ref,
            table_input=glue.CfnTable.TableInputProperty(
                name=f"{catalog}_events",
                storage_descriptor=glue.CfnTable.StorageDescriptorProperty(
                    columns=[
                        glue.CfnTable.ColumnProperty(name="id", type="bigint"),
                        glue.CfnTable.ColumnProperty(name="name", type="string"),
                        glue.CfnTable.ColumnProperty(name="timestamp", type="timestamp"),
                    ],
                    location=f"s3://{bucket.bucket_name}/data/",
                    input_format="org.apache.hadoop.mapred.TextInputFormat",
                    output_format="org.apache.hadoop.hive.ql.io.HiveIgnoreKeyTextOutputFormat",
                    serde_info=glue.CfnTable.SerdeInfoProperty(
                        serialization_library="org.apache.hadoop.hive.serde2.lazy.LazySimpleSerDe",
                    ),
                ),
            ),
        )
        table.apply_removal_policy(RemovalPolicy.DESTROY)

        export(self, "StackName", self.stack_name, "Stack Name")
        export(self, "TableName", table.ref, "Table Name")
        export(self, "DatabaseName", database.ref, "Database Name")
        export(self, "BucketName", bucket.bucket_name, "S3 Data Bucket Name")


_QUERY_EXECUTOR = """
import json

import boto3


def handler(event, context):
    athena = boto3.client('athena')
    queries = [
        "SELECT COUNT(*) FROM {db}.{table}",
        "SELECT name, created_date FROM {db}.{table} LIMIT 10",
    ]
    results = []
    for i, query in enumerate(queries):
        response = athena.start_query_execution(QueryString=query, WorkGroup="{workgroup}")
        results.append({{'query': i + 1, 'query_id': response['QueryExecutionId'], 'sql': query}})
    return {{'statusCode': 200, 'body': json.dumps(results)}}
"""


class AthenaWorkgroupStack(cdk.Stack):
    """A results bucket, a Glue table, an enforced workgroup and a function that queries it."""

    def __init__(self, scope, construct_id, *, prefix: str, **kwargs):
        super().__init__(scope, construct_id, **kwargs)
        catalog = prefix.replace("-", "_")
        results_bucket = _bucket(self, "AthenaQueryResultsS3")

        database = glue.CfnDatabase(
            self, "AnalyticsDatabase",
            catalog_id=self.account,
            database_input=glue.CfnDatabase.DatabaseInputProperty(
                name=f"{catalog}_analytics_db",
                description="Analytics dataset for dashboard reporting",
            ),
        )
        database.apply_removal_policy(RemovalPolicy.DESTROY)
        table_name = f"{catalog}_analytics_data"
        table = glue.CfnTable(
            self, "SampleTable",
            catalog_id=self.account,
            database_name=database.ref,
            table_input=glue.CfnTable.TableInputProperty(
                name=table_name,
                table_type="EXTERNAL_TABLE",
                storage_descriptor=glue.CfnTable.StorageDescriptorProperty(
                    columns=[
                        glue.CfnTable.ColumnProperty(name="id", type="bigint"),
                        glue.CfnTable.ColumnProperty(name="name", type="string"),
                        glue.CfnTable.ColumnProperty(name="created_date", type="date"),
                    ],
                    location=f"s3://{results_bucket.bucket_name}/data/",
                    input_format="org.apache.hadoop.mapred.TextInputFormat",
                    output_format="org.apache.hadoop.hive.ql.io.HiveIgnoreKeyTextOutputFormat",
                    serde_info=glue.CfnTable.SerdeInfoProperty(
                        serialization_library="org.apache.hadoop.hive.serde2.lazy.LazySimpleSerDe",
                    ),
                ),
            ),
        )
        table.apply_removal_policy(RemovalPolicy.DESTROY)

        workgroup = athena.CfnWorkGroup(
            self, "AnalyticsWorkgroup",
            name=f"{prefix}-analytics",
            # Queries leave the workgroup non-empty; a stack delete must still delete it.
            recursive_delete_option=True,
            work_group_configuration=athena.CfnWorkGroup.WorkGroupConfigurationProperty(
                result_configuration=athena.CfnWorkGroup.ResultConfigurationProperty(
                    output_location=f"s3://{results_bucket.bucket_name}/results/",
                ),
                enforce_work_group_configuration=True,
            ),
        )
        workgroup.apply_removal_policy(RemovalPolicy.DESTROY)

        log_group = logs.LogGroup(self, "QueryExecutorFunctionLogGroup",
                                  removal_policy=RemovalPolicy.DESTROY)
        executor = lambda_.Function(
            self, "QueryExecutorFunction",
            log_group=log_group,
            runtime=lambda_.Runtime.PYTHON_3_11,
            handler="index.handler",
            code=lambda_.Code.from_inline(_QUERY_EXECUTOR.format(
                db=database.ref, table=table_name, workgroup=workgroup.ref)),
        )
        executor.apply_removal_policy(RemovalPolicy.DESTROY)
        executor.add_to_role_policy(iam.PolicyStatement(
            actions=["athena:StartQueryExecution", "athena:GetQueryExecution", "glue:GetTable",
                     "glue:GetDatabase"],
            resources=["*"],
        ))
        results_bucket.grant_read_write(executor)

        invoke = cr.AwsCustomResource(
            self, "InvokeLambda",
            on_create=cr.AwsSdkCall(
                service="Lambda",
                action="invoke",
                parameters={"FunctionName": executor.function_name},
                physical_resource_id=cr.PhysicalResourceId.of("lambda-invoke"),
            ),
            policy=cr.AwsCustomResourcePolicy.from_statements([
                iam.PolicyStatement(actions=["lambda:InvokeFunction"],
                                    resources=[executor.function_arn]),
            ]),
        )
        # The queries it starts write into the results bucket; empty it only once they ran.
        results_bucket.node.find_child("AutoDeleteObjectsCustomResource").node.add_dependency(
            invoke)

        export(self, "DatabaseName", database.ref)
        export(self, "WorkgroupName", workgroup.ref)
        export(self, "QueryResultsBucket", results_bucket.bucket_name)
        export(self, "LambdaFunctionName", executor.function_name)


class CodeBuildStack(cdk.Stack):
    def __init__(self, scope, construct_id, *, prefix: str, **kwargs):
        super().__init__(scope, construct_id, **kwargs)
        node_version = 24
        image = codebuild.LinuxBuildImage.AMAZON_LINUX_2_5
        project = codebuild.Project(
            self, "buildProject",
            project_name=f"{prefix}-build",
            environment=codebuild.BuildEnvironment(build_image=image,
                                                   compute_type=codebuild.ComputeType.SMALL),
            build_spec=codebuild.BuildSpec.from_object({
                "version": "0.2",
                "phases": {
                    "install": {
                        "runtime-versions": {"nodejs": node_version},
                        "commands": ["node -v", "npm -v"],
                    },
                },
            }),
        )
        project.apply_removal_policy(RemovalPolicy.DESTROY)
        export(self, "BuildImageID", image.image_id, "CodeBuild Image ID")
        export(self, "NodeVersion", str(node_version), "Node.js Version")
        export(self, "ProjectName", project.project_name, "CodeBuild Project Name")


_WEB_SUMMARY_HANDLER = """
const { DynamoDBClient, ScanCommand } = require('@aws-sdk/client-dynamodb');
const client = new DynamoDBClient();

exports.handler = async (event) => {
  const path = event.path;
  const tableName = process.env.TABLE_NAME;
  if (path === '/samples') {
    const result = await client.send(new ScanCommand({ TableName: tableName, Limit: 3 }));
    return { statusCode: 200, body: JSON.stringify(result.Items) };
  }
  if (path === '/count') {
    const result = await client.send(new ScanCommand({
      TableName: tableName,
      FilterExpression: '#status = :status',
      ExpressionAttributeNames: { '#status': 'status' },
      ExpressionAttributeValues: { ':status': { S: 'completed' } },
      Select: 'COUNT',
    }));
    return { statusCode: 200, body: JSON.stringify({ count: result.Count }) };
  }
  if (path === '/workflows') {
    const result = await client.send(new ScanCommand({
      TableName: tableName,
      ProjectionExpression: 'workflowId',
    }));
    const workflows = [...new Set(result.Items.map(item => item.workflowId.S))];
    return { statusCode: 200, body: JSON.stringify({ workflows }) };
  }
  return { statusCode: 404, body: 'Not found' };
};
"""


class WebSummaryStack(cdk.Stack):
    """A table with a GSI, a function scanning it, and a REST API in front of the function.

    The API has no deployment, so it is reachable only through TestInvokeMethod.
    """

    def __init__(self, scope, construct_id, *, prefix: str, **kwargs):
        super().__init__(scope, construct_id, **kwargs)
        table = dynamodb.Table(
            self, "table",
            table_name=f"{prefix}-web-summary",
            partition_key=dynamodb.Attribute(name="id", type=dynamodb.AttributeType.STRING),
            sort_key=dynamodb.Attribute(name="timestamp", type=dynamodb.AttributeType.STRING),
            billing_mode=dynamodb.BillingMode.PAY_PER_REQUEST,
            removal_policy=RemovalPolicy.DESTROY,
        )
        table.add_global_secondary_index(
            index_name="WorkflowIndex",
            partition_key=dynamodb.Attribute(name="workflowId",
                                             type=dynamodb.AttributeType.STRING),
        )

        log_group = logs.LogGroup(self, "QueryLambdaLogGroup", removal_policy=RemovalPolicy.DESTROY)
        query_fn = lambda_.Function(
            self, "QueryLambda",
            log_group=log_group,
            runtime=lambda_.Runtime.NODEJS_22_X,
            handler="index.handler",
            code=lambda_.Code.from_inline(_WEB_SUMMARY_HANDLER),
            environment={"TABLE_NAME": table.table_name},
        )
        table.grant_read_data(query_fn)
        query_fn.apply_removal_policy(RemovalPolicy.DESTROY)

        api = apigateway.RestApi(self, "WebSummaryApi", rest_api_name=f"{prefix}-web-summary-api",
                                 deploy=False)
        api.apply_removal_policy(RemovalPolicy.DESTROY)
        integration = apigateway.LambdaIntegration(query_fn)
        for path in ("samples", "count", "workflows"):
            api.root.add_resource(path).add_method("GET", integration)

        _batch_write(self, "PopulateData", table, [
            {"id": {"S": "web-001"}, "timestamp": {"S": "2024-01-15T10:00:00Z"},
             "workflowId": {"S": "wf-alpha"}, "status": {"S": "completed"}},
            {"id": {"S": "web-002"}, "timestamp": {"S": "2024-01-15T11:30:00Z"},
             "workflowId": {"S": "wf-beta"}, "status": {"S": "processing"}},
            {"id": {"S": "web-003"}, "timestamp": {"S": "2024-01-15T12:45:00Z"},
             "workflowId": {"S": "wf-alpha"}, "status": {"S": "completed"}},
        ], "sample-data")

        export(self, "DynamoDBTableName", table.table_name, "Name of the DynamoDB table")
        export(self, "RestApiId", api.rest_api_id, "REST API serving /samples, /count, /workflows")


_TASKS = [
    ("CONT001", "TASK001", "PENDING", "user1@example.com", "HIGH", "Initial task 1"),
    ("CONT002", "TASK002", "IN_PROGRESS", "user2@example.com", "MEDIUM", "Initial task 2"),
    ("CONT003", "TASK003", "COMPLETED", "user3@example.com", "LOW", "Content review task"),
    ("CONT004", "TASK004", "PENDING", "user4@example.com", "HIGH", "Security audit task"),
    ("CONT005", "TASK005", "IN_PROGRESS", "user1@example.com", "MEDIUM", "Database optimization"),
    ("CONT006", "TASK006", "BLOCKED", "user2@example.com", "HIGH", "API integration"),
    ("CONT007", "TASK007", "PENDING", "user3@example.com", "LOW", "Documentation update"),
    ("CONT008", "TASK008", "IN_PROGRESS", "user4@example.com", "MEDIUM", "Performance testing"),
    ("CONT009", "TASK009", "COMPLETED", "user1@example.com", "HIGH", "Code review"),
    ("CONT010", "TASK010", "PENDING", "user2@example.com", "MEDIUM", "UI enhancement"),
    ("CONT011", "TASK011", "IN_PROGRESS", "user3@example.com", "HIGH", "Security patch"),
    ("CONT012", "TASK012", "BLOCKED", "user4@example.com", "LOW", "Database backup"),
    ("CONT013", "TASK013", "COMPLETED", "user1@example.com", "MEDIUM", "Load testing"),
    ("CONT014", "TASK014", "PENDING", "user2@example.com", "HIGH", "Feature implementation"),
    ("CONT015", "TASK015", "IN_PROGRESS", "user3@example.com", "LOW", "Bug fixing"),
    ("CONT016", "TASK016", "COMPLETED", "user4@example.com", "MEDIUM", "User acceptance testing"),
    ("CONT017", "TASK017", "BLOCKED", "user1@example.com", "HIGH", "Infrastructure upgrade"),
    ("CONT018", "TASK018", "PENDING", "user2@example.com", "LOW", "Monitoring setup"),
    ("CONT019", "TASK019", "IN_PROGRESS", "user3@example.com", "MEDIUM", "Data migration"),
    ("CONT020", "TASK020", "COMPLETED", "user4@example.com", "HIGH", "Final deployment"),
]


class WorkTableStack(cdk.Stack):
    """A task table with six global secondary indexes and twenty seeded tasks."""

    def __init__(self, scope, construct_id, **kwargs):
        super().__init__(scope, construct_id, **kwargs)
        table = dynamodb.Table(
            self, "TaskManagementTable",
            partition_key=dynamodb.Attribute(name="ContentId", type=dynamodb.AttributeType.STRING),
            sort_key=dynamodb.Attribute(name="TaskId", type=dynamodb.AttributeType.STRING),
            billing_mode=dynamodb.BillingMode.PAY_PER_REQUEST,
            removal_policy=RemovalPolicy.DESTROY,
        )
        string, number = dynamodb.AttributeType.STRING, dynamodb.AttributeType.NUMBER
        for name, pk, sk in (
            ("TaskStatus_CreationTime", ("TaskStatus", string), ("CreationTime", number)),
            ("TaskId", ("TaskId", string), None),
            ("CreationTime", ("CreationTime", number), None),
            ("ContentIdOnly", ("ContentId", string), None),
            ("AssignedTo_TaskStatus", ("AssignedTo", string), ("TaskStatus", string)),
            ("Priority_CreationTime", ("Priority", string), ("CreationTime", number)),
        ):
            table.add_global_secondary_index(
                index_name=name,
                partition_key=dynamodb.Attribute(name=pk[0], type=pk[1]),
                sort_key=dynamodb.Attribute(name=sk[0], type=sk[1]) if sk else None,
                projection_type=dynamodb.ProjectionType.ALL,
            )

        content_id = "CONT012"
        created = str(int(time.time() * 1000))
        _batch_write(self, "InitialRecords", table, [
            {"ContentId": {"S": cid}, "TaskId": {"S": tid}, "TaskStatus": {"S": status},
             "CreationTime": {"N": created}, "AssignedTo": {"S": who},
             "Priority": {"S": priority}, "Description": {"S": description}}
            for cid, tid, status, who, priority, description in _TASKS
        ], "InitialRecords")

        export(self, "TableName", table.table_name, "DynamoDB Table Name")
        export(self, "ContentId", content_id, "A sample content ID")
        export(self, "TableArn", table.table_arn, "DynamoDB Table ARN")


def _user(uid: str, ts: str, status: str | None, category: str, score: str, name: str,
          email: str | None = None) -> dict:
    item = {"id": {"S": uid}, "timestamp": {"N": ts}, "category": {"S": category},
            "score": {"N": score}, "name": {"S": name}}
    if status is not None:
        item["status"] = {"S": status}
    if email is not None:
        item["email"] = {"S": email}
    return item


class ItemsTableStack(cdk.Stack):
    """A table of users and websites, the websites without a status attribute."""

    def __init__(self, scope, construct_id, *, prefix: str, **kwargs):
        super().__init__(scope, construct_id, **kwargs)
        table = dynamodb.Table(
            self, "ItemsTable",
            partition_key=dynamodb.Attribute(name="id", type=dynamodb.AttributeType.STRING),
            sort_key=dynamodb.Attribute(name="timestamp", type=dynamodb.AttributeType.NUMBER),
            removal_policy=RemovalPolicy.DESTROY,
            billing_mode=dynamodb.BillingMode.PAY_PER_REQUEST,
            table_name=f"{prefix}-items",
        )
        _batch_write(self, "PopulateItems", table, [
            _user("user-001", "1700000000", "active", "premium", "95", "John Doe",
                  "john@example.com"),
            _user("user-002", "1700000001", "inactive", "basic", "67", "Jane Smith",
                  "jane@example.com"),
            _user("user-003", "1700000002", "active", "premium", "88", "Bob Wilson",
                  "bob@example.com"),
            _user("website-001", "1700000003", None, "websites", "70", "website1.com"),
            _user("website-002", "1700000004", None, "websites", "50", "website2.com"),
            _user("website-003", "1700000005", None, "websites", "72", "website3.com"),
        ], "populate-items")
        export(self, "TableName", table.table_name, "The DynamoDB table name")
        export(self, "AttributeNames", "status", "The DynamoDB table attribute names")


class StatusTableStack(cdk.Stack):
    """A table of users in four statuses."""

    def __init__(self, scope, construct_id, *, prefix: str, **kwargs):
        super().__init__(scope, construct_id, **kwargs)
        table = dynamodb.Table(
            self, "ItemsTable",
            partition_key=dynamodb.Attribute(name="id", type=dynamodb.AttributeType.STRING),
            sort_key=dynamodb.Attribute(name="timestamp", type=dynamodb.AttributeType.NUMBER),
            removal_policy=RemovalPolicy.DESTROY,
            billing_mode=dynamodb.BillingMode.PAY_PER_REQUEST,
            table_name=f"{prefix}-statuses",
        )
        _batch_write(self, "PopulateItems", table, [
            _user("user-001", "1700000000", "active", "premium", "95", "John Doe",
                  "john@example.com"),
            _user("user-002", "1700000001", "inactive", "basic", "67", "Jane Smith",
                  "jane@example.com"),
            _user("user-003", "1700000002", "pending", "standard", "78", "Bob Wilson",
                  "bob@example.com"),
            _user("user-004", "1700000003", "suspended", "basic", "45", "Alice Brown",
                  "alice@example.com"),
            _user("user-005", "1700000004", "active", "premium", "92", "Charlie Davis",
                  "charlie@example.com"),
        ], "populate-items")
        export(self, "TableName", table.table_name, "The DynamoDB table name")


class TagTableStack(cdk.Stack):
    """A table seeded with tag/ResolvedAt rows, and a scan counting the empty-tag resolved ones."""

    def __init__(self, scope, construct_id, *, prefix: str, **kwargs):
        super().__init__(scope, construct_id, **kwargs)
        table = dynamodb.Table(
            self, "DynamoDBTable",
            table_name=f"{prefix}-resolved",
            partition_key=dynamodb.Attribute(name="id", type=dynamodb.AttributeType.STRING),
            billing_mode=dynamodb.BillingMode.PAY_PER_REQUEST,
            removal_policy=RemovalPolicy.DESTROY,
        )
        populate = cr.AwsCustomResource(
            self, "PopulateData",
            on_create=cr.AwsSdkCall(
                service="DynamoDB",
                action="batchWriteItem",
                parameters={"RequestItems": {table.table_name: [
                    {"PutRequest": {"Item": {"id": {"S": "item1"}, "tag": {"S": ""},
                                             "ResolvedAt": {"N": "1640995200"}}}},
                    {"PutRequest": {"Item": {"id": {"S": "item2"}, "tag": {"S": ""},
                                             "ResolvedAt": {"N": "1672531200"}}}},
                    {"PutRequest": {"Item": {"id": {"S": "item3"}, "tag": {"S": "active"},
                                             "ResolvedAt": {"N": "0"}}}},
                ]}},
                physical_resource_id=cr.PhysicalResourceId.of("data-population"),
            ),
            policy=cr.AwsCustomResourcePolicy.from_statements([
                iam.PolicyStatement(effect=iam.Effect.ALLOW, actions=["dynamodb:BatchWriteItem"],
                                    resources=[table.table_arn]),
            ]),
        )
        count_query = cr.AwsCustomResource(
            self, "CountQuery",
            on_create=cr.AwsSdkCall(
                service="DynamoDB",
                action="scan",
                parameters={
                    "TableName": table.table_name,
                    "FilterExpression": "tag = :empty_tag AND ResolvedAt > :zero",
                    "ExpressionAttributeValues": {":empty_tag": {"S": ""}, ":zero": {"N": "0"}},
                    "Select": "COUNT",
                    "ConsistentRead": True,
                },
                physical_resource_id=cr.PhysicalResourceId.of("count-query"),
            ),
            policy=cr.AwsCustomResourcePolicy.from_statements([
                iam.PolicyStatement(effect=iam.Effect.ALLOW, actions=["dynamodb:Scan"],
                                    resources=[table.table_arn]),
            ]),
        )
        count_query.node.add_dependency(populate)
        export(self, "TableName", table.table_name, "DynamoDB table name")
        export(self, "RecordCount", count_query.get_response_field("Count"),
               "Count of records with empty tag and ResolvedAt > 0")


class FlowLogsStack(cdk.Stack):
    """A VPC, two ENIs (one behind a deny-all NACL) with flow logs, and two instances."""

    def __init__(self, scope, construct_id, *, azs: list[str], **kwargs):
        super().__init__(scope, construct_id, **kwargs)
        vpc = _vpc(
            self, "Vpc", azs,
            subnet_configuration=[
                ec2.SubnetConfiguration(cidr_mask=24, name="Public",
                                        subnet_type=ec2.SubnetType.PUBLIC),
                ec2.SubnetConfiguration(cidr_mask=24, name="Private",
                                        subnet_type=ec2.SubnetType.PRIVATE_WITH_EGRESS),
            ],
        )
        allowed_sg = ec2.SecurityGroup(self, "AllowedSG", vpc=vpc, allow_all_outbound=True)
        # HTTP is admitted from the VPC only, never from any address.
        allowed_sg.add_ingress_rule(ec2.Peer.ipv4(vpc.vpc_cidr_block), ec2.Port.tcp(80),
                                    "Allow HTTP from inside the VPC")
        blocked_sg = ec2.SecurityGroup(self, "BlockedSG", vpc=vpc, allow_all_outbound=False)

        restrictive_nacl = ec2.NetworkAcl(
            self, "RestrictiveNACL", vpc=vpc,
            subnet_selection=ec2.SubnetSelection(subnets=[vpc.private_subnets[1]]),
        )
        restrictive_nacl.add_entry(
            "DenyAllIngress",
            rule_number=100,
            traffic=ec2.AclTraffic.all_traffic(),
            direction=ec2.TrafficDirection.INGRESS,
            rule_action=ec2.Action.DENY,
            cidr=ec2.AclCidr.any_ipv4(),
        )

        accepted_eni = ec2.CfnNetworkInterface(
            self, "AcceptedENI",
            subnet_id=vpc.private_subnets[0].subnet_id,
            group_set=[allowed_sg.security_group_id],
            description="ENI that accepts traffic",
        )
        rejected_eni = ec2.CfnNetworkInterface(
            self, "RejectedENI",
            subnet_id=vpc.private_subnets[1].subnet_id,
            group_set=[blocked_sg.security_group_id],
            description="ENI that rejects traffic",
        )
        log_group_1 = logs.LogGroup(self, "FlowLogGroup1", retention=logs.RetentionDays.ONE_WEEK,
                                    removal_policy=RemovalPolicy.DESTROY)
        log_group_2 = logs.LogGroup(self, "FlowLogGroup2", retention=logs.RetentionDays.ONE_WEEK,
                                    removal_policy=RemovalPolicy.DESTROY)
        flow_log_role = iam.Role(
            self, "FlowLogRole",
            assumed_by=iam.ServicePrincipal("vpc-flow-logs.amazonaws.com"),
            inline_policies={"FlowLogPolicy": iam.PolicyDocument(statements=[
                iam.PolicyStatement(
                    actions=["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents",
                             "logs:DescribeLogGroups", "logs:DescribeLogStreams"],
                    resources=["*"],
                ),
            ])},
        )
        for logical_id, eni, group, tag in (
            ("FlowLog1", accepted_eni, log_group_1, "AcceptedENI-FlowLog"),
            ("FlowLog2", rejected_eni, log_group_2, "RejectedENI-FlowLog"),
        ):
            ec2.CfnFlowLog(
                self, logical_id,
                resource_type="NetworkInterface",
                resource_id=eni.attr_id,
                traffic_type="ALL",
                log_destination_type="cloud-watch-logs",
                log_group_name=group.log_group_name,
                deliver_logs_permission_arn=flow_log_role.role_arn,
                tags=[cdk.CfnTag(key="Name", value=tag)],
            )

        instance_1 = ec2.Instance(
            self, "TestInstance1",
            vpc=vpc,
            instance_type=ec2.InstanceType.of(ec2.InstanceClass.T3, ec2.InstanceSize.MICRO),
            machine_image=ec2.MachineImage.latest_amazon_linux2023(),
            vpc_subnets=ec2.SubnetSelection(subnets=[vpc.private_subnets[0]]),
            security_group=allowed_sg,
            user_data=ec2.UserData.for_linux(),
            require_imdsv2=True,
        )
        instance_2 = ec2.Instance(
            self, "TestInstance2",
            vpc=vpc,
            instance_type=ec2.InstanceType.of(ec2.InstanceClass.T3, ec2.InstanceSize.MICRO),
            machine_image=ec2.MachineImage.latest_amazon_linux2023(),
            vpc_subnets=ec2.SubnetSelection(subnets=[vpc.private_subnets[1]]),
            security_group=blocked_sg,
            user_data=ec2.UserData.for_linux(),
            require_imdsv2=True,
        )
        # Outbound traffic goes to the region's own EC2 endpoint, never a third-party host.
        probe = f"https://ec2.{self.region}.amazonaws.com/"
        instance_1.user_data.add_commands(
            "yum update -y",
            "yum install -y httpd",
            "systemctl start httpd",
            "systemctl enable httpd",
            'echo "<h1>Test Server 1</h1>" > /var/www/html/index.html',
            f"while true; do curl -s {probe} > /dev/null 2>&1; sleep 30; done &",
        )
        instance_2.user_data.add_commands(
            "yum update -y",
            f"while true; do curl -s --connect-timeout 5 {probe} > /dev/null 2>&1; sleep 30; "
            "done &",
        )

        export(self, "AcceptedENIId", accepted_eni.attr_id, "ENI ID")
        export(self, "RejectedENIId", rejected_eni.attr_id, "ENI ID")
        export(self, "FlowLogGroup1Name", log_group_1.log_group_name, "VPC Flow log group")
        export(self, "FlowLogGroup2Name", log_group_2.log_group_name, "VPC Flow log group")
        export(self, "SecurityGroup1", allowed_sg.security_group_id, "Security group ID")
        export(self, "SecurityGroup2", blocked_sg.security_group_id, "Security group ID")
        export(self, "VpcId", vpc.vpc_id)
        export(self, "VpcCidr", vpc.vpc_cidr_block)
        export(self, "RestrictedSubnetId", vpc.private_subnets[1].subnet_id)
        export(self, "Instance1Id", instance_1.instance_id)
        export(self, "Instance2Id", instance_2.instance_id)


class EcsStack(cdk.Stack):
    """An ECS cluster with an EC2 capacity provider and one Fargate nginx service."""

    def __init__(self, scope, construct_id, *, prefix: str, azs: list[str], **kwargs):
        super().__init__(scope, construct_id, **kwargs)
        vpc = _vpc(self, "EcsVpc", azs)
        cluster = ecs.Cluster(self, "EcsCluster", cluster_name=f"{prefix}-cluster", vpc=vpc)

        min_capacity, max_capacity, desired_capacity = 2, 3, 2
        instance_role = iam.Role(
            self, "ASGInstanceRole",
            assumed_by=iam.ServicePrincipal("ec2.amazonaws.com"),
            managed_policies=[
                iam.ManagedPolicy.from_aws_managed_policy_name(
                    "service-role/AmazonEC2ContainerServiceforEC2Role"),
                iam.ManagedPolicy.from_aws_managed_policy_name("AmazonSSMManagedInstanceCore"),
            ],
        )
        # Without a group of its own the instance takes the VPC's default group, which the app's
        # restrictDefaultSecurityGroup flag empties, and its agent could never reach ECS.
        instance_sg = ec2.SecurityGroup(self, "InstanceSecurityGroup", vpc=vpc,
                                        description="Capacity-provider instances; no ingress")
        launch_template = ec2.LaunchTemplate(
            self, "ASGLaunchTemplate",
            role=instance_role,
            security_group=instance_sg,
            machine_image=ecs.EcsOptimizedImage.amazon_linux2023(),
            instance_type=ec2.InstanceType.of(ec2.InstanceClass.T3, ec2.InstanceSize.MEDIUM),
            user_data=ec2.UserData.for_linux(),
        )
        asg = autoscaling.AutoScalingGroup(
            self, "DefaultAutoScalingGroup",
            vpc=vpc,
            launch_template=launch_template,
            desired_capacity=desired_capacity,
            min_capacity=min_capacity,
            max_capacity=max_capacity,
        )
        capacity_provider = ecs.AsgCapacityProvider(self, "AsgCapacityProvider",
                                                    auto_scaling_group=asg)
        cluster.add_asg_capacity_provider(capacity_provider)

        task_definition = ecs.FargateTaskDefinition(
            self, "TaskDef", family=f"{prefix}-taskdefinition1", memory_limit_mib=512, cpu=256)
        container = task_definition.add_container(
            "ECSContainer",
            container_name=f"{prefix}-container1",
            image=ecs.ContainerImage.from_registry("public.ecr.aws/nginx/nginx:1.30"),
            memory_limit_mib=512,
            cpu=256,
            logging=ecs.LogDrivers.aws_logs(stream_prefix="my-app"),
            port_mappings=[ecs.PortMapping(container_port=80, protocol=ecs.Protocol.TCP)],
        )
        service = ecs.FargateService(self, "FargateService", cluster=cluster,
                                     task_definition=task_definition, desired_count=1)

        export(self, "AutoScalingGroupMinCapacity", str(min_capacity))
        export(self, "AutoScalingGroupMaxCapacity", str(max_capacity))
        export(self, "AutoScalingGroupDesiredCapacity", str(desired_capacity))
        export(self, "AutoScalingGroupName", asg.auto_scaling_group_name)
        export(self, "CapacityProviderName", capacity_provider.capacity_provider_name)
        export(self, "ClusterName", cluster.cluster_name, "The name of the ECS cluster")
        export(self, "ClusterArn", cluster.cluster_arn, "The ARN of the ECS cluster")
        export(self, "NormalContainerName", container.container_name,
               "The name of the ECS container")
        export(self, "FargateServiceName", service.service_name, "Name of fargateService")
        export(self, "FargateTaskFamily", task_definition.family, "Family of the task definition")
        export(self, "NormalTaskDefinitionARN", task_definition.task_definition_arn,
               "ARN of the ECS TaskDefinition")


class DnsStack(cdk.Stack):
    """A VPC with an S3 interface endpoint and a private zone whose CNAME names the endpoint."""

    def __init__(self, scope, construct_id, *, prefix: str, azs: list[str], **kwargs):
        super().__init__(scope, construct_id, **kwargs)
        vpc = _vpc(self, "ServiceVPC", azs, nat_gateways=0, enable_dns_hostnames=True,
                   enable_dns_support=True)
        vpc.apply_removal_policy(RemovalPolicy.DESTROY)
        endpoint = ec2.InterfaceVpcEndpoint(
            self, "ServiceVPCE",
            vpc=vpc,
            service=ec2.InterfaceVpcEndpointAwsService.S3,
            private_dns_enabled=False,
        )
        endpoint.apply_removal_policy(RemovalPolicy.DESTROY)
        # A private zone: its names resolve only inside the VPC, never from a public resolver.
        zone_name = f"{prefix}.local"
        zone = route53.PrivateHostedZone(
            self, "ServiceHostedZone",
            zone_name=zone_name,
            vpc=vpc,
            comment="Hosted zone for the internal service",
        )
        zone.apply_removal_policy(RemovalPolicy.DESTROY)
        endpoint_dns = cdk.Fn.select(1, cdk.Fn.split(":", cdk.Fn.select(
            0, endpoint.vpc_endpoint_dns_entries)))
        route53.CnameRecord(
            self, "ServiceCNAME",
            zone=zone,
            record_name="api",
            domain_name=endpoint_dns,
            ttl=Duration.minutes(5),
            comment="CNAME record for proxied service access",
        )

        export(self, "VPCId", vpc.vpc_id, "VPC ID")
        export(self, "VPCEEndpointId", endpoint.vpc_endpoint_id, "VPC Endpoint ID")
        export(self, "VPCEEndpointDNS", endpoint_dns, "VPC Endpoint DNS Name")
        export(self, "HostedZoneId", zone.hosted_zone_id, "Route53 Hosted Zone ID")
        export(self, "CNAMERecord", f"api.{zone_name}", "CNAME Record for Service Access")


class MonitoredBucketsStack(cdk.Stack):
    """Three named buckets: tiering, metrics with two alarms, and lifecycle rules with an object.

    A function-backed custom resource reports the third bucket's size at deploy.
    """

    def __init__(self, scope, construct_id, *, prefix: str, **kwargs):
        super().__init__(scope, construct_id, **kwargs)
        version = False
        ownership_enforced = s3.ObjectOwnership.BUCKET_OWNER_ENFORCED
        bucket_1 = s3.Bucket(
            self, "BucketWithoutAlarm",
            versioned=version,
            object_ownership=ownership_enforced,
            bucket_name=f"{prefix}-bucket1",
            block_public_access=s3.BlockPublicAccess.BLOCK_ALL,
            intelligent_tiering_configurations=[s3.IntelligentTieringConfiguration(
                name="MyIntelligentTieringConfig",
                prefix="documents/",
                tags=[s3.Tag(key="department", value="finance")],
                archive_access_tier_time=Duration.days(90),
                deep_archive_access_tier_time=Duration.days(180),
            )],
            auto_delete_objects=True,
            removal_policy=RemovalPolicy.DESTROY,
            encryption=s3.BucketEncryption.S3_MANAGED,
            enforce_ssl=True,
        )
        bucket_2 = s3.Bucket(
            self, "BucketWithAlarm",
            versioned=True,
            bucket_name=f"{prefix}-bucket2",
            encryption=s3.BucketEncryption.S3_MANAGED,
            object_ownership=ownership_enforced,
            block_public_access=s3.BlockPublicAccess.BLOCK_ALL,
            auto_delete_objects=True,
            removal_policy=RemovalPolicy.DESTROY,
            metrics=[s3.BucketMetrics(id="EntireBucketMetrics")],
        )
        objects_alarm = cloudwatch.Metric(
            namespace="AWS/S3", metric_name="NumberOfObjects",
            # S3 publishes the daily object count only under StorageType=AllStorageTypes.
            dimensions_map={"BucketName": bucket_2.bucket_name, "StorageType": "AllStorageTypes"},
            statistic="Average", period=Duration.days(1),
        ).create_alarm(
            self, "NumberOfObjectsAlarm",
            evaluation_periods=1, threshold=1000000,
            comparison_operator=cloudwatch.ComparisonOperator.GREATER_THAN_THRESHOLD,
            alarm_description="Alarm when bucket has more than 1 million objects",
        )
        size_alarm = cloudwatch.Metric(
            namespace="AWS/S3", metric_name="BucketSizeBytes",
            dimensions_map={"BucketName": bucket_2.bucket_name, "StorageType": "StandardStorage"},
            statistic="Average", period=Duration.days(1),
        ).create_alarm(
            self, "BucketSizeAlarm",
            evaluation_periods=1, threshold=5000000000,
            comparison_operator=cloudwatch.ComparisonOperator.GREATER_THAN_THRESHOLD,
            alarm_description="Alarm when bucket size exceeds 5 GB",
        )

        ownership_writer = s3.ObjectOwnership.OBJECT_WRITER
        bucket_3 = s3.Bucket(
            self, "BucketWithLifeCycleRules",
            lifecycle_rules=[
                s3.LifecycleRule(transitions=[s3.Transition(
                    storage_class=s3.StorageClass.INFREQUENT_ACCESS,
                    transition_after=Duration.days(30))]),
                s3.LifecycleRule(transitions=[s3.Transition(
                    storage_class=s3.StorageClass.GLACIER, transition_after=Duration.days(90))]),
                s3.LifecycleRule(expiration=Duration.days(365)),
                s3.LifecycleRule(prefix="logs/", expiration=Duration.days(30)),
                s3.LifecycleRule(abort_incomplete_multipart_upload_after=Duration.days(7)),
                s3.LifecycleRule(prefix="temp/", expiration=Duration.days(7),
                                 noncurrent_version_expiration=Duration.days(1)),
            ],
            versioned=True,
            bucket_name=f"{prefix}-bucket3",
            encryption=s3.BucketEncryption.S3_MANAGED,
            object_ownership=ownership_writer,
            access_control=s3.BucketAccessControl.PRIVATE,
            block_public_access=s3.BlockPublicAccess.BLOCK_ALL,
            removal_policy=RemovalPolicy.DESTROY,
            auto_delete_objects=True,
        )
        _grant_auto_delete(self, bucket_1, bucket_2, bucket_3)
        cdk.Tags.of(bucket_3).add("BucketOwner", "TeamA")

        create_file = cr.AwsCustomResource(
            self, "CreateFile",
            on_create=cr.AwsSdkCall(
                service="S3",
                action="putObject",
                parameters={"Bucket": bucket_3.bucket_name, "Key": "example.txt",
                            "Body": "Hello, World!", "ContentType": "text/plain"},
                physical_resource_id=cr.PhysicalResourceId.of("file-example.txt"),
            ),
            policy=cr.AwsCustomResourcePolicy.from_statements([
                iam.PolicyStatement(actions=["s3:PutObject"],
                                    resources=[bucket_3.arn_for_objects("*")]),
            ]),
        )

        size_log_group = logs.LogGroup(self, "BucketSizeCalculatorLogGroup",
                                       removal_policy=RemovalPolicy.DESTROY)
        size_fn = lambda_.Function(
            self, "BucketSizeCalculator",
            log_group=size_log_group,
            runtime=lambda_.Runtime.PYTHON_3_12,
            handler="index.handler",
            timeout=Duration.minutes(5),
            memory_size=512,
            code=lambda_.Code.from_inline(_BUCKET_SIZE_HANDLER),
        )
        bucket_3.grant_read(size_fn)
        size = cdk.CustomResource(
            self, "BucketSizeCalculation",
            service_token=size_fn.function_arn,
            properties={"BucketName": bucket_3.bucket_name,
                        "UpdateTimestamp": datetime.now(UTC).isoformat()},
        )
        # Sized once the object it writes is in the bucket, so the reported size is fixed.
        size.node.add_dependency(create_file)
        size_fn.add_to_role_policy(iam.PolicyStatement(
            actions=["s3:ListBucket", "s3:GetObject"],
            resources=[bucket_3.bucket_arn, f"{bucket_3.bucket_arn}/*"],
        ))
        size_fn.add_permission(
            "CustomResourcePermission",
            principal=iam.ServicePrincipal("cloudformation.amazonaws.com"),
            action="lambda:InvokeFunction",
        )

        export(self, "AllS3BucketNames",
               ", ".join(b.bucket_name for b in (bucket_1, bucket_2, bucket_3)))
        export(self, "S3BucketWithAlarm", bucket_2.bucket_name)
        export(self, "VersioningStatus", str(version).lower())
        export(self, "BlockPublicAccessStatus", "false")
        export(self, "VersioningEnabledBucket", bucket_2.bucket_name)
        export(self, "EmptyS3Bucket1", bucket_1.bucket_name)
        export(self, "EmptyS3Bucket2", bucket_2.bucket_name)
        export(self, "S3BucketWithLifeCycleRules", bucket_3.bucket_name)
        # S3's own spelling of each object-ownership setting.
        export(self, "ACLStatus1", "BucketOwnerEnforced", "ACL status of the bucket1")
        export(self, "ACLStatus2", "BucketOwnerEnforced", "ACL status of the bucket2")
        export(self, "ACLStatus3", "ObjectWriter", "ACL status of the bucket3")
        export(self, "TotalBucketSize", size.get_att_string("TotalSize"))
        export(self, "BucketSizeAlarmName", size_alarm.alarm_name)
        export(self, "BucketSizeAlarmMetricName", "BucketSizeBytes")
        export(self, "NumberOfObjectsAlarmName", objects_alarm.alarm_name)
        export(self, "NumberOfObjectsAlarmMetricName", "NumberOfObjects")


_BUCKET_SIZE_HANDLER = """
import json

import boto3
import cfnresponse

EMPTY = {'TotalSize': 0, 'TotalSizeGB': 0, 'TotalSizeMB': 0, 'TotalObjects': 0}


def handler(event, context):
    print(f"Received event: {json.dumps(event)}")
    try:
        if event['RequestType'] in ['Create', 'Update']:
            s3 = boto3.client('s3')
            bucket_name = event['ResourceProperties']['BucketName']
            total_size = 0
            total_objects = 0
            for page in s3.get_paginator('list_objects_v2').paginate(Bucket=bucket_name):
                for obj in page.get('Contents', []):
                    total_size += int(obj['Size'])
                    total_objects += 1
            data = {
                'TotalSize': total_size,
                'TotalSizeGB': round(total_size / (1024 * 1024 * 1024), 2),
                'TotalSizeMB': round(total_size / (1024 * 1024), 2),
                'TotalObjects': total_objects,
            }
            print(f"Calculated sizes: {json.dumps(data)}")
            cfnresponse.send(event, context, cfnresponse.SUCCESS, data)
        else:
            cfnresponse.send(event, context, cfnresponse.SUCCESS, EMPTY)
    except Exception as e:
        print(f"Error calculating bucket size: {str(e)}")
        cfnresponse.send(event, context, cfnresponse.FAILED, EMPTY)
"""


class BucketPairStack(cdk.Stack):
    """Two named buckets, each holding sample.txt under its own folder."""

    def __init__(self, scope, construct_id, *, prefix: str, **kwargs):
        super().__init__(scope, construct_id, **kwargs)
        bucket_1 = _bucket(self, "Bucket1", bucket_name=f"{prefix}-product-docs")
        bucket_2 = _bucket(self, "Bucket2", bucket_name=f"{prefix}-sample-docs")
        _grant_auto_delete(self, bucket_1, bucket_2)
        sub_dir_1, sub_dir_2 = "mydocuments/", "yourdocuments/"
        s3deploy.BucketDeployment(
            self, "DeployFiles1",
            sources=[s3deploy.Source.data(f"{sub_dir_1}sample.txt", "Hello world!!.")],
            destination_bucket=bucket_1,
        )
        s3deploy.BucketDeployment(
            self, "DeployFiles2",
            sources=[s3deploy.Source.data(f"{sub_dir_2}sample.txt", "Hello world!!.")],
            destination_bucket=bucket_2,
        )
        export(self, "Bucket1Name", bucket_1.bucket_name, "First S3 Bucket name")
        export(self, "Bucket2Name", bucket_2.bucket_name, "Second S3 Bucket name")
        export(self, "SubDirectory1Name", sub_dir_1, "S3 bucket folder")
        export(self, "SubDirectory2Name", sub_dir_2, "S3 bucket folder")


class TableBucketStack(cdk.Stack):
    def __init__(self, scope, construct_id, *, prefix: str, **kwargs):
        super().__init__(scope, construct_id, **kwargs)
        table_bucket = s3tables.CfnTableBucket(self, "TableBucket",
                                               table_bucket_name=f"{prefix}-tables")
        table_bucket.apply_removal_policy(RemovalPolicy.DESTROY)
        export(self, "TableBucketName", table_bucket.table_bucket_name)
        export(self, "TableBucketArn", table_bucket.attr_table_bucket_arn)


class BucketPolicyUsersStack(cdk.Stack):
    """A bucket with one JSON object, readable by one of two users through its bucket policy."""

    def __init__(self, scope, construct_id, *, prefix: str, **kwargs):
        super().__init__(scope, construct_id, **kwargs)
        bucket = _bucket(self, "Bucket")
        content = {
            "message": "Profile access test file",
            "timestamp": datetime.now(UTC).isoformat(),
            "testData": {"id": 1, "status": "active"},
        }
        s3deploy.BucketDeployment(
            self, "DeployFile",
            sources=[s3deploy.Source.json_data("test-data.json", content)],
            destination_bucket=bucket,
        )
        dev_user = iam.User(self, "DevProfileUser", user_name=f"{prefix}-dev-profile-user")
        dev_user.apply_removal_policy(RemovalPolicy.DESTROY)
        staging_user = iam.User(self, "StagingProfileUser",
                                user_name=f"{prefix}-staging-profile-user")
        staging_user.apply_removal_policy(RemovalPolicy.DESTROY)
        # Only the dev user is granted, and only through the bucket policy.
        bucket.add_to_resource_policy(iam.PolicyStatement(
            sid="AllowDevProfileRead",
            effect=iam.Effect.ALLOW,
            principals=[iam.ArnPrincipal(dev_user.user_arn)],
            actions=["s3:GetObject", "s3:ListBucket"],
            resources=[bucket.bucket_arn, bucket.arn_for_objects("*")],
        ))
        export(self, "BucketName", bucket.bucket_name, "Bucket Name")
        export(self, "DevProfileUserName", dev_user.user_name, "Dev Profile Username")
        export(self, "StagingProfileUserName", staging_user.user_name, "Staging Profile Username")
        export(self, "Content", json.dumps(content), "Content of the file inside S3 bucket")


class BucketSetStack(cdk.Stack):
    """Three empty buckets and one holding a text file."""

    def __init__(self, scope, construct_id, **kwargs):
        super().__init__(scope, construct_id, **kwargs)
        empty = [_bucket(self, f"{ordinal}EmptyBucket") for ordinal in ("First", "Second", "Third")]
        with_file = _bucket(self, "BucketWithSomeFile")
        s3deploy.BucketDeployment(
            self, "DeployFile",
            sources=[s3deploy.Source.data("samplefile.txt", "Hello, this is a sample text file!")],
            destination_bucket=with_file,
        )
        export(self, "BucketWithFile", with_file.bucket_name, "Bucket that having content")
        for i, bucket in enumerate(empty, start=1):
            export(self, f"EmptyBucket{i}", bucket.bucket_name, "Bucket Name")


class OrderBucketStack(cdk.Stack):
    """A named bucket holding one document, with every public access block setting on."""

    def __init__(self, scope, construct_id, *, prefix: str, **kwargs):
        super().__init__(scope, construct_id, **kwargs)
        bucket = _bucket(self, "Bucket", bucket_name=f"{prefix}-orders")
        _grant_auto_delete(self, bucket)
        sub_dir = "documents/"
        s3deploy.BucketDeployment(
            self, "DeployFile",
            sources=[s3deploy.Source.data(f"{sub_dir}sample.txt", "Hello world!!.")],
            destination_bucket=bucket,
        )
        export(self, "BucketName", bucket.bucket_name, "S3 Bucket name")
        export(self, "SubDirectoryName", sub_dir, "S3 bucket folder")


class DevBucketStack(cdk.Stack):
    def __init__(self, scope, construct_id, *, prefix: str, **kwargs):
        super().__init__(scope, construct_id, **kwargs)
        bucket = _bucket(self, "bucket", bucket_name=f"{prefix}-devbucket")
        _grant_auto_delete(self, bucket)
        s3deploy.BucketDeployment(
            self, "S3DeployFile",
            sources=[s3deploy.Source.data("dev_data.txt", "sample text file uploaded to S3.")],
            destination_bucket=bucket,
        )
        export(self, "BucketName", bucket.bucket_name, "The name of the S3 bucket")


class VectorBucketStack(cdk.Stack):
    """A vector bucket with two 123-dimension cosine indexes."""

    def __init__(self, scope, construct_id, *, prefix: str, **kwargs):
        super().__init__(scope, construct_id, **kwargs)
        name = f"{prefix}-vectors"
        vector_bucket = cdk.CfnResource(
            self, "MyCfnVectorBucket",
            type="AWS::S3Vectors::VectorBucket",
            properties={"EncryptionConfiguration": {"SseType": "AES256"},
                        "VectorBucketName": name},
        )
        indexes = []
        for logical_id, index_name in (("MyCfnIndex", "index-name-99"),
                                       ("MyCfnIndex2", "index-name-100")):
            index = cdk.CfnResource(
                self, logical_id,
                type="AWS::S3Vectors::Index",
                properties={"DataType": "float32", "Dimension": 123, "DistanceMetric": "cosine",
                            "IndexName": index_name, "VectorBucketName": name},
            )
            index.add_dependency(vector_bucket)
            indexes.append(index)
        # A vector bucket's Ref is its ARN, so the name is exported as declared.
        export(self, "VectorBucketName", name, "Name of the Vector Bucket")
        export(self, "FirstVectorIndex", indexes[0].get_att("IndexArn").to_string(),
               "ARN of the First Index")
        export(self, "SecondVectorIndex", indexes[1].get_att("IndexArn").to_string(),
               "ARN of the Second Index")


class KmsBucketStack(cdk.Stack):
    def __init__(self, scope, construct_id, *, prefix: str, **kwargs):
        super().__init__(scope, construct_id, **kwargs)
        bucket = _bucket(self, "Bucket", encryption=s3.BucketEncryption.KMS_MANAGED,
                         bucket_name=f"{prefix}-kms-data")
        _grant_auto_delete(self, bucket)
        object_name = "sample.csv"
        s3deploy.BucketDeployment(
            self, "DeployFile",
            sources=[s3deploy.Source.data(object_name, _PEOPLE_CSV)],
            destination_bucket=bucket,
        )
        export(self, "BucketName", bucket.bucket_name, "The S3 Bucket name")
        export(self, "ObjectName", object_name, "The S3 object name")


_PEOPLE_CSV = "Name,Age,City\nJohn,25,New York\nJane,30,London\nBob,35,Paris"

#: The product rows, indented as the source template literal keeps them.
PRODUCTS_CSV = (
    "product_id,name,category,price,stock,description\n"
    "        PROD001,Gaming Laptop,Electronics,1299.99,10,High-performance gaming laptop\n"
    "        PROD002,Wireless Mouse,Electronics,29.99,50,Ergonomic wireless mouse\n"
    "        PROD003,Coffee Maker,Appliances,79.99,25,Programmable coffee maker\n"
    "        PROD004,Running Shoes,Sports,89.99,30,Professional running shoes\n"
    "        PROD005,Backpack,Accessories,49.99,40,Water-resistant backpack"
)


class CsvBucketStack(cdk.Stack):
    def __init__(self, scope, construct_id, **kwargs):
        super().__init__(scope, construct_id, **kwargs)
        bucket = _bucket(self, "S3Bucket")
        file_name = "products.csv"
        s3deploy.BucketDeployment(
            self, "CSVFilesUpload",
            destination_bucket=bucket,
            sources=[s3deploy.Source.data(file_name, PRODUCTS_CSV)],
        )
        export(self, "CsvBucketName", bucket.bucket_name)
        export(self, "FileName", file_name)


_DELAYED_UPLOAD = """
import json
import time

import boto3
import urllib3


def send(event, context, status, data={}):
    urllib3.PoolManager().request('PUT', event['ResponseURL'], body=json.dumps({
        'Status': status, 'Reason': 'See CloudWatch', 'PhysicalResourceId': context.log_stream_name,
        'StackId': event['StackId'], 'RequestId': event['RequestId'],
        'LogicalResourceId': event['LogicalResourceId'], 'Data': data,
    }), headers={'Content-Type': ''})


def handler(event, context):
    try:
        if event['RequestType'] != 'Delete':
            bucket = event['ResourceProperties']['BucketName']
            time.sleep(5)
            boto3.client('s3').put_object(Bucket=bucket, Key='archive_data.txt',
                                          Body='Archived records from 2021 migration')
        send(event, context, 'SUCCESS')
    except Exception:
        send(event, context, 'FAILED')
"""


class TimedUploadsStack(cdk.Stack):
    """A versioned bucket whose second object lands after the first, via a delayed handler."""

    def __init__(self, scope, construct_id, *, prefix: str, **kwargs):
        super().__init__(scope, construct_id, **kwargs)
        bucket = _bucket(self, "bucket", bucket_name=f"{prefix}-timed-uploads")
        _grant_auto_delete(self, bucket)
        first_upload = s3deploy.BucketDeployment(
            self, "fileUpload",
            sources=[s3deploy.Source.data("prod_data.txt",
                                          "Production data for e-commerce system")],
            destination_bucket=bucket,
            retain_on_delete=False,
        )
        delayed_fn = lambda_.Function(
            self, "DelayedUploadFn",
            runtime=lambda_.Runtime.PYTHON_3_12,
            handler="index.handler",
            timeout=Duration.seconds(120),
            code=lambda_.Code.from_inline(_DELAYED_UPLOAD),
        )
        bucket.grant_put(delayed_fn)
        delayed = cdk.CustomResource(self, "DelayedUpload", service_token=delayed_fn.function_arn,
                                     properties={"BucketName": bucket.bucket_name})
        delayed.node.add_dependency(first_upload)
        export(self, "BucketName", bucket.bucket_name, "The name of the S3 bucket")


class ExportTablesStack(cdk.Stack):
    """Four point-in-time-recovery tables, each seeded, and an export bucket open to DynamoDB."""

    def __init__(self, scope, construct_id, *, prefix: str, **kwargs):
        super().__init__(scope, construct_id, **kwargs)
        bucket = _bucket(self, "S3ExportBucket", bucket_name=f"{prefix}-ddb-export")
        _grant_auto_delete(self, bucket)

        tables = {}
        for logical_id, kind in (("UsersTable", "users"), ("ProductsTable", "products"),
                                 ("OrdersTable", "orders"), ("InventoryTable", "inventory")):
            tables[kind] = dynamodb.Table(
                self, logical_id,
                table_name=f"{prefix}-{kind}",
                partition_key=dynamodb.Attribute(name="id", type=dynamodb.AttributeType.STRING),
                billing_mode=dynamodb.BillingMode.PAY_PER_REQUEST,
                point_in_time_recovery_specification=dynamodb.PointInTimeRecoverySpecification(
                    point_in_time_recovery_enabled=True),
                removal_policy=RemovalPolicy.DESTROY,
            )

        created_at = datetime.now(UTC).isoformat()
        singular = {"users": "user", "products": "product", "orders": "order",
                    "inventory": "inventory"}
        cr.AwsCustomResource(
            self, "AllTablesInitialData",
            on_create=cr.AwsSdkCall(
                service="DynamoDB",
                action="batchWriteItem",
                parameters={"RequestItems": {
                    table.table_name: [
                        {"PutRequest": {"Item": {
                            "id": {"S": f"{singular[kind]}_{n}"},
                            "name": {"S": f"{singular[kind].title()} Record {n}"},
                            "createdAt": {"S": created_at},
                        }}}
                        for n in (1, 2)
                    ]
                    for kind, table in tables.items()
                }},
                physical_resource_id=cr.PhysicalResourceId.of("AllTablesInitialData"),
            ),
            policy=cr.AwsCustomResourcePolicy.from_sdk_calls(
                resources=[t.table_arn for t in tables.values()]),
        )

        sources = [
            s3deploy.Source.json_data("exports/orders/manifest-summary.json", {
                "version": "2020-06-30",
                "exportArn": "arn:aws:dynamodb:us-east-1:123456789012:table/orders/export/"
                             "01234567890123-abcdef",
                "exportTime": "2024-01-15T10:00:00.000Z",
                "tableArn": "arn:aws:dynamodb:us-east-1:123456789012:table/orders",
                "tableId": "abcd1234-5678-90ab-cdef-1234567890ab",
                "billingMode": "PAY_PER_REQUEST",
                "itemCount": 2,
                "outputFormat": "DYNAMODB_JSON",
            }),
            s3deploy.Source.json_data("exports/orders/manifest-files.json", {
                "dataFileS3Key": "exports/orders/data/",
                "manifestFilesS3Key": "exports/orders/",
            }),
            s3deploy.Source.data("exports/orders/data/item-0001.json.gz",
                                 '{"id":{"S":"order_1"},"name":{"S":"Order 1"}}'),
            s3deploy.Source.data("exports/orders/data/item-0002.json.gz",
                                 '{"id":{"S":"order_2"},"name":{"S":"Order 2"}}'),
            s3deploy.Source.data("exports/orders/_started", ""),
        ]
        for kind in ("users", "products", "inventory"):
            sources += [
                s3deploy.Source.json_data(f"exports/{kind}/manifest-summary.json", {
                    "version": "2020-06-30",
                    "tableArn": f"arn:aws:dynamodb:us-east-1:123456789012:table/{kind}",
                }),
                s3deploy.Source.data(f"exports/{kind}/data/item-0001.json.gz",
                                     f'{{"id":{{"S":"{singular[kind]}_1"}}}}'),
                s3deploy.Source.data(f"exports/{kind}/data/item-0002.json.gz",
                                     f'{{"id":{{"S":"{singular[kind]}_2"}}}}'),
                s3deploy.Source.data(f"exports/{kind}/_started", ""),
            ]
        s3deploy.BucketDeployment(self, "ExportDataDeployment", sources=sources,
                                  destination_bucket=bucket, prune=False)

        bucket.add_to_resource_policy(iam.PolicyStatement(
            effect=iam.Effect.ALLOW,
            actions=["s3:PutObject", "s3:GetObject", "s3:AbortMultipartUpload",
                     "s3:ListMultipartUploadParts", "s3:ListBucket"],
            principals=[iam.ServicePrincipal("dynamodb.amazonaws.com")],
            resources=[bucket.arn_for_objects("*"), bucket.bucket_arn],
        ))

        export(self, "UsersTableName", tables["users"].table_name, "Users Table Name")
        export(self, "ProductsTableName", tables["products"].table_name, "Products Table Name")
        export(self, "OrdersTableName", tables["orders"].table_name, "Orders Table Name")
        export(self, "InventoryTableName", tables["inventory"].table_name, "Inventory Table Name")
        export(self, "BucketName", bucket.bucket_name, "Export Bucket Name")
        export(self, "Path", "exports/orders/", "Export path Name")


class DataStoreStack(cdk.Stack):
    """A bucket, a table, and a private MySQL instance in a VPC of its own."""

    def __init__(self, scope, construct_id, *, prefix: str, azs: list[str], **kwargs):
        super().__init__(scope, construct_id, **kwargs)
        bucket = s3.Bucket(
            self, "S3Bucket",
            removal_policy=RemovalPolicy.DESTROY,
            auto_delete_objects=False,
            encryption=s3.BucketEncryption.S3_MANAGED,
            block_public_access=s3.BlockPublicAccess.BLOCK_ALL,
            enforce_ssl=True,
        )
        table = dynamodb.Table(
            self, "DynamoDBTable",
            table_name=f"{prefix}-datastore",
            partition_key=dynamodb.Attribute(name="id", type=dynamodb.AttributeType.STRING),
            billing_mode=dynamodb.BillingMode.PAY_PER_REQUEST,
            removal_policy=RemovalPolicy.DESTROY,
        )
        vpc = _vpc(self, "MyVPC", azs)
        database = rds.DatabaseInstance(
            self, "RDSInstance",
            engine=rds.DatabaseInstanceEngine.mysql(version=rds.MysqlEngineVersion.VER_8_0),
            vpc=vpc,
            instance_type=ec2.InstanceType.of(ec2.InstanceClass.T3, ec2.InstanceSize.MICRO),
            database_name="MyDatabase",
            instance_identifier=f"{prefix}-db",
            removal_policy=RemovalPolicy.DESTROY,
            deletion_protection=False,
            delete_automated_backups=True,
            allocated_storage=20,
            storage_type=rds.StorageType.GP2,
            multi_az=False,
            publicly_accessible=False,
        )
        export(self, "RDSDBInstanceIdentifier", database.instance_identifier,
               "RDS database instance name")
        export(self, "RDSEndpoint", database.instance_endpoint.hostname)
        export(self, "VpcId", vpc.vpc_id)
        export(self, "S3BucketName", bucket.bucket_name, "The name of the S3 bucket")
        export(self, "DynamoDBTableName", table.table_name, "The name of the DynamoDB table")


class StreamTablesStack(cdk.Stack):
    """A table streaming changes to Kinesis, and a table whose resource policy names a user."""

    def __init__(self, scope, construct_id, *, prefix: str, **kwargs):
        super().__init__(scope, construct_id, **kwargs)
        pay_per_request = dynamodb.BillingMode.PAY_PER_REQUEST
        provisioned = dynamodb.BillingMode.PROVISIONED
        stream = kinesis.Stream(self, "MyKinesisStream", stream_name=f"{prefix}-stream",
                                shard_count=1, removal_policy=RemovalPolicy.DESTROY)
        table_1 = dynamodb.Table(
            self, "TableWithStream",
            partition_key=dynamodb.Attribute(name="id", type=dynamodb.AttributeType.STRING),
            table_name=f"{prefix}-streamed",
            billing_mode=provisioned,
            removal_policy=RemovalPolicy.DESTROY,
            kinesis_stream=stream,
        )
        table_2 = dynamodb.Table(
            self, "TableWithPolicy",
            table_name=f"{prefix}-with-policy",
            partition_key=dynamodb.Attribute(name="id", type=dynamodb.AttributeType.STRING),
            billing_mode=pay_per_request,
            removal_policy=RemovalPolicy.DESTROY,
        )
        # IAM is global: the user's name carries the region so both regions' stacks coexist.
        user = iam.User(self, "DynamoDBUser", user_name=f"{prefix}-ddb-user-{self.region}")
        policy = self.to_json_string(iam.PolicyDocument(statements=[
            iam.PolicyStatement(
                effect=iam.Effect.ALLOW,
                principals=[iam.ArnPrincipal(user.user_arn)],
                actions=["dynamodb:GetItem", "dynamodb:PutItem", "dynamodb:UpdateItem",
                         "dynamodb:DeleteItem"],
                resources=[table_2.table_arn],
            ),
        ]).to_json())
        put_policy = cr.AwsSdkCall(
            service="DynamoDB",
            action="putResourcePolicy",
            parameters={"ResourceArn": table_2.table_arn, "Policy": policy},
            physical_resource_id=cr.PhysicalResourceId.of(f"{table_2.table_arn}-policy"),
        )
        cr.AwsCustomResource(
            self, "TableResourcePolicy",
            on_create=put_policy,
            on_update=put_policy,
            on_delete=cr.AwsSdkCall(service="DynamoDB", action="deleteResourcePolicy",
                                    parameters={"ResourceArn": table_2.table_arn}),
            policy=cr.AwsCustomResourcePolicy.from_statements([
                iam.PolicyStatement(
                    effect=iam.Effect.ALLOW,
                    actions=["dynamodb:PutResourcePolicy", "dynamodb:DeleteResourcePolicy"],
                    resources=[table_2.table_arn],
                ),
            ]),
        )
        export(self, "DynamoDBTableWithStream", table_1.table_name)
        export(self, "DynamoDBTableTableWithPolicy", table_2.table_name)
        export(self, "KinesisStreamName", stream.stream_name)
        export(self, "ProvisionedBillingMode", provisioned.value, "The type of the Billing Mode")
        export(self, "PayPerRequestBillingMode", pay_per_request.value,
               "The type of the Billing Mode")
        export(self, "DDBUser", user.user_name, "The name of the DynamoDB user")


class FanoutStack(cdk.Stack):
    """A topic with two subscribed queues."""

    def __init__(self, scope, construct_id, *, prefix: str, **kwargs):
        super().__init__(scope, construct_id, **kwargs)
        topic = sns.Topic(self, "SNSTopic", topic_name=f"{prefix}-inventory-updates")
        topic.apply_removal_policy(RemovalPolicy.DESTROY)
        queues = []
        for n in (1, 2):
            queue = sqs.Queue(self, f"SQSQueue{n}", queue_name=f"{prefix}-queue-{n}")
            queue.apply_removal_policy(RemovalPolicy.DESTROY)
            topic.add_subscription(subscriptions.SqsSubscription(queue))
            queues.append(queue)
        export(self, "NUMSubscribers", str(len(queues)), "The number of subscribed queues")
        export(self, "Topic1Name", topic.topic_arn, "The ARN of the SNS topic 1")
        export(self, "QueueName", queues[0].queue_arn, "The ARN of the SQS queue")
        export(self, "SecondQueueName", queues[1].queue_arn, "The ARN of the second SQS queue")
        export(self, "QueueUrl", queues[0].queue_url)
        export(self, "SecondQueueUrl", queues[1].queue_url)


class SsmNodesStack(cdk.Stack):
    """Six SSM-managed instances: Amazon Linux 2023, two Ubuntu 22.04, two Windows and SLES."""

    def __init__(self, scope, construct_id, *, prefix: str, azs: list[str], sles_ami: str,
                 **kwargs):
        super().__init__(scope, construct_id, **kwargs)
        agent_version = "3.3.3050.0-1"
        vpc = _vpc(self, "VPC", azs, nat_gateways=1)
        vpc.apply_removal_policy(RemovalPolicy.DESTROY)
        role = iam.Role(
            self, "SSMRole",
            role_name=f"{prefix}-ssm-{self.region}",
            assumed_by=iam.ServicePrincipal("ec2.amazonaws.com"),
            managed_policies=[
                iam.ManagedPolicy.from_aws_managed_policy_name("AmazonSSMManagedInstanceCore")],
        )
        role.apply_removal_policy(RemovalPolicy.DESTROY)
        micro = ec2.InstanceType.of(ec2.InstanceClass.T3, ec2.InstanceSize.MICRO)
        ubuntu = ("/aws/service/canonical/ubuntu/server/22.04/stable/current/amd64/hvm/ebs-gp2/"
                  "ami-id")

        def node(logical_id: str, name: str, image: ec2.IMachineImage, **extra) -> ec2.Instance:
            instance = ec2.Instance(self, logical_id, vpc=vpc, role=role, instance_type=micro,
                                    machine_image=image, instance_name=f"{prefix}-{name}",
                                    require_imdsv2=True, **extra)
            instance.apply_removal_policy(RemovalPolicy.DESTROY)
            return instance

        node_1 = node("SSMNode1", "al2023",
                      ec2.AmazonLinuxImage(generation=ec2.AmazonLinuxGeneration.AMAZON_LINUX_2023),
                      user_data=ec2.UserData.for_linux())
        node_1.user_data.add_commands(
            'echo "===== STARTING USER DATA SCRIPT ====="',
            'echo "Removing SSM agent"',
            "sudo yum remove -y amazon-ssm-agent",
            "sudo yum install -y https://s3.amazonaws.com/ec2-downloads-windows/SSMAgent/"
            f"{agent_version}/linux_amd64/amazon-ssm-agent.rpm",
            "sudo systemctl restart amazon-ssm-agent",
            'echo "Verifying installed SSM Agent version..."',
            "amazon-ssm-agent --version",
            'echo "$(which amazon-ssm-agent)"',
            'echo "===== USER DATA SCRIPT COMPLETED ====="',
        )
        ubuntu_1 = node("UbuntuSSMNode1", "ubuntu1", ec2.MachineImage.from_ssm_parameter(ubuntu))
        ubuntu_2 = node("UbuntuSSMNode2", "ubuntu2", ec2.MachineImage.from_ssm_parameter(ubuntu))
        windows_1 = node("WindowsSSMNode1", "windows2022", ec2.WindowsImage(
            ec2.WindowsVersion.WINDOWS_SERVER_2022_ENGLISH_FULL_BASE))
        windows_2 = node("WindowsSSMNode2", "windows2016", ec2.WindowsImage(
            ec2.WindowsVersion.WINDOWS_SERVER_2016_ENGLISH_FULL_BASE))
        sles = node("SLESNode", "sles", ec2.MachineImage.generic_linux({self.region: sles_ami}))
        # SLES starts its agent only when told to.
        sles.user_data.add_commands(
            'echo "===== STARTING USER DATA SCRIPT ====="',
            "sudo systemctl restart amazon-ssm-agent",
            "sudo systemctl status amazon-ssm-agent",
            'echo "===== USER DATA SCRIPT COMPLETED ====="',
        )

        instances = [node_1, windows_1, windows_2, ubuntu_1, ubuntu_2, sles]
        export(self, "AllEC2InstanceIds", ", ".join(i.instance_id for i in instances))
        export(self, "SSMLinux2023Node", node_1.instance_id,
               "ID of the SSM Amazon Linux 2023 managed instance")
        export(self, "NumberOfManagedNodes", "6")
        export(self, "FirstSSMWindowsNode", windows_1.instance_id,
               "ID of the Windows Server 2022 managed node")
        export(self, "NumberOfWindows2022ManagedNodes", "1")
        export(self, "FirstUbuntuNode", ubuntu_1.instance_id,
               "ID of the ubuntu node with version 22.04")
        export(self, "SecondUbuntuNode", ubuntu_2.instance_id,
               "ID of the second ubuntu node also with version 22.04")
        export(self, "NumberOfLinuxManagedNodes", "1")
        export(self, "NumberOfLinux2023ManagedNodes", "1")
        export(self, "SecondSSMWindowsNode", windows_2.instance_id,
               "ID of the Windows Server 2016 managed node")
        export(self, "SLESSSMNode", sles.instance_id, "The ID of the SLES managed nodes")
        export(self, "NumberOfSlesManagedNodes", "1")
        export(self, "SSMAgentVersion", agent_version, "Custom SSM agent version")
        export(self, "SSMCustomVersionNode", node_1.instance_id,
               f"Instance ID where SSM agent version is {agent_version}")


class WebAclStack(cdk.Stack):
    """A regional web ACL that allows by default and blocks an IP over 2000 requests."""

    def __init__(self, scope, construct_id, *, prefix: str, **kwargs):
        super().__init__(scope, construct_id, **kwargs)
        rule_name, priority, limit = "RateLimitRule", 1, 2000
        web_acl = wafv2.CfnWebACL(
            self, "WebAcl",
            default_action=wafv2.CfnWebACL.DefaultActionProperty(allow={}),
            scope="REGIONAL",
            visibility_config=wafv2.CfnWebACL.VisibilityConfigProperty(
                cloud_watch_metrics_enabled=True, metric_name="WebACLMetric",
                sampled_requests_enabled=True),
            name=f"{prefix}-web-acl",
            description="Web ACL with basic security rules",
            rules=[wafv2.CfnWebACL.RuleProperty(
                name=rule_name,
                priority=priority,
                statement=wafv2.CfnWebACL.StatementProperty(
                    rate_based_statement=wafv2.CfnWebACL.RateBasedStatementProperty(
                        limit=limit, aggregate_key_type="IP")),
                action=wafv2.CfnWebACL.RuleActionProperty(block={}),
                visibility_config=wafv2.CfnWebACL.VisibilityConfigProperty(
                    sampled_requests_enabled=True, cloud_watch_metrics_enabled=True,
                    metric_name=rule_name),
            )],
        )
        export(self, "WebAclId", web_acl.attr_id, "Web ACL ID")
        export(self, "WebAclName", f"{prefix}-web-acl", "Web ACL name")
        export(self, "WebAclArn", web_acl.attr_arn, "Web ACL ARN")
        export(self, "WafConsoleUrl",
               f"https://console.aws.amazon.com/wafv2/homev2/web-acl/{web_acl.attr_id}/"
               f"{web_acl.scope}", "WAF Console URL")
        export(self, "WebAcldefaultAction", "allow", "WebAcl default action")
        export(self, "RuleName", rule_name, "WAF Rule Name")
        export(self, "RulePriority", str(priority), "WAF Rule Priority")
        export(self, "RuleRateLimit", str(limit), "WAF Rule Rate Limit")


def build(app: cdk.App) -> None:
    """Every stack of the estate; none imports another's exports."""
    account, prefix = app.node.try_get_context("account"), app.node.try_get_context("prefix")
    region = app.node.try_get_context("region")
    peer_region = app.node.try_get_context("peer_region")
    azs = app.node.try_get_context("azs").split(",")
    qualifier = app.node.try_get_context("qualifier")

    def kw(r: str) -> dict:
        # A synthesizer binds to one stack; each stack gets its own.
        return {"env": cdk.Environment(account=account, region=r),
                "synthesizer": cdk.DefaultStackSynthesizer(qualifier=qualifier)}

    def stack(cls, part: str, r: str = region, **extra) -> None:
        cls(app, f"{prefix}-{part}", stack_name=f"{prefix}-{part}", **extra, **kw(r))

    named = {"prefix": prefix}
    stack(AppRolesStack, "AppRoles", **named)
    stack(AthenaTableStack, "AthenaTable", **named)
    stack(AthenaWorkgroupStack, "AthenaWorkgroup", **named)
    stack(CodeBuildStack, "CodeBuild", **named)
    stack(WebSummaryStack, "WebSummary", **named)
    stack(WorkTableStack, "WorkTable")
    stack(ItemsTableStack, "ItemsTable", **named)
    stack(StatusTableStack, "StatusTable", **named)
    stack(TagTableStack, "TagTable", **named)
    stack(FlowLogsStack, "FlowLogs", azs=azs)
    stack(DnsStack, "Dns", azs=azs, **named)
    stack(BucketPairStack, "BucketPair", **named)
    stack(BucketPolicyUsersStack, "BucketPolicyUsers", **named)
    stack(BucketSetStack, "BucketSet")
    stack(OrderBucketStack, "OrderBucket", **named)
    stack(DevBucketStack, "DevBucket", **named)
    stack(VectorBucketStack, "VectorBucket", **named)
    stack(KmsBucketStack, "KmsBucket", **named)
    stack(CsvBucketStack, "CsvBucket")
    stack(TimedUploadsStack, "TimedUploads", **named)
    stack(ExportTablesStack, "ExportTables", **named)
    stack(TableBucketStack, "TableBucket", **named)
    stack(DataStoreStack, "DataStore", azs=azs, **named)
    stack(StreamTablesStack, "StreamTables", **named)
    stack(EcsStack, "Ecs", azs=azs, **named)
    stack(MonitoredBucketsStack, "MonitoredBuckets", **named)
    stack(SsmNodesStack, "SsmNodes", azs=azs, sles_ami=app.node.try_get_context("sles_ami"),
          **named)
    stack(WebAclStack, "WebAcl", **named)
    stack(StreamTablesStack, "StreamTablesPeer", peer_region, **named)
    stack(FanoutStack, "Fanout", peer_region, **named)


app = cdk.App()
# Each region's zone lookup is answered from context, so synth makes no AWS call.
for _region, _azs in (
    (app.node.try_get_context("region"), app.node.try_get_context("azs")),
    (app.node.try_get_context("peer_region"), app.node.try_get_context("peer_azs")),
):
    app.node.set_context(
        f"availability-zones:account={app.node.try_get_context('account')}:region={_region}",
        _azs.split(","),
    )
build(app)
app.synth()
