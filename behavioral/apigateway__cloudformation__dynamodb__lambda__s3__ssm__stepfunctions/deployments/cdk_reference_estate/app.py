#!/usr/bin/env python3
"""A reference-architecture estate: thirty-nine independent stacks, one per architecture.

Serverless APIs, event chains, state machines, a Lex bot, AppSync, Batch, a disabled CloudFront
distribution, Backup, WAF, EC2 hosts, Image Builder, two pipelines, Transfer Family, Route 53
Resolver, an Amazon MQ broker, DynamoDB streams, load-balanced Auto Scaling and Fargate services,
Service Catalog and an Aurora Serverless v2 cluster. Nothing is reachable from outside its VPC:
REST APIs have no deployment (TestInvokeMethod drives them), the WebSocket API has no stage, the
GraphQL API is private, load balancers are internal and admit only their VPC, instances sit in
private subnets, the SFTP endpoint has no Elastic IPs and the distribution is disabled.

Context:
  account, region -- the environment
  prefix          -- stack ids are "<prefix>-<Part>"; every fixed physical name starts with it
  qualifier       -- bootstrap qualifier (functions, layers and templates are file assets)
  azs             -- comma-separated availability zones, the answer to every VPC's zone lookup
"""
import json
import re
import tempfile
from pathlib import Path

import aws_cdk as cdk
from aws_cdk import Duration, RemovalPolicy, Tags
from aws_cdk import aws_amazonmq as amazonmq
from aws_cdk import aws_apigateway as apigateway
from aws_cdk import aws_apigatewayv2 as apigatewayv2
from aws_cdk import aws_appsync as appsync
from aws_cdk import aws_autoscaling as autoscaling
from aws_cdk import aws_backup as backup
from aws_cdk import aws_batch as batch
from aws_cdk import aws_cloudfront as cloudfront
from aws_cdk import aws_cloudfront_origins as origins
from aws_cdk import aws_cloudwatch as cloudwatch
from aws_cdk import aws_codebuild as codebuild
from aws_cdk import aws_codecommit as codecommit
from aws_cdk import aws_codedeploy as codedeploy
from aws_cdk import aws_codepipeline as codepipeline
from aws_cdk import aws_codepipeline_actions as cpactions
from aws_cdk import aws_cognito as cognito
from aws_cdk import aws_dynamodb as dynamodb
from aws_cdk import aws_ec2 as ec2
from aws_cdk import aws_ecr as ecr
from aws_cdk import aws_ecs as ecs
from aws_cdk import aws_ecs_patterns as ecs_patterns
from aws_cdk import aws_efs as efs
from aws_cdk import aws_elasticloadbalancingv2 as elbv2
from aws_cdk import aws_events as events
from aws_cdk import aws_events_targets as targets
from aws_cdk import aws_iam as iam
from aws_cdk import aws_imagebuilder as imagebuilder
from aws_cdk import aws_kms as kms
from aws_cdk import aws_lambda as lambda_
from aws_cdk import aws_lambda_event_sources as event_sources
from aws_cdk import aws_lex as lex
from aws_cdk import aws_logs as logs
from aws_cdk import aws_rds as rds
from aws_cdk import aws_route53resolver as route53resolver
from aws_cdk import aws_s3 as s3
from aws_cdk import aws_s3_notifications as s3n
from aws_cdk import aws_secretsmanager as secretsmanager
from aws_cdk import aws_servicecatalog as servicecatalog
from aws_cdk import aws_sns as sns
from aws_cdk import aws_sns_subscriptions as sns_subscriptions
from aws_cdk import aws_sqs as sqs
from aws_cdk import aws_ssm as ssm
from aws_cdk import aws_stepfunctions as sfn
from aws_cdk import aws_stepfunctions_tasks as tasks
from aws_cdk import aws_transfer as transfer
from aws_cdk import aws_wafv2 as wafv2
from aws_cdk import custom_resources as cr

_ASSETS = Path(__file__).resolve().parent / "assets"
DESTROY = RemovalPolicy.DESTROY
NODE20 = lambda_.Runtime.NODEJS_20_X
PUBLIC, PRIVATE, ISOLATED = (ec2.SubnetType.PUBLIC, ec2.SubnetType.PRIVATE_WITH_EGRESS,
                             ec2.SubnetType.PRIVATE_ISOLATED)


def exports(stack: cdk.Stack, **outputs: str | tuple[str, str]) -> None:
    """Outputs exported as "<stack name>-<name>", each a value or a (value, description) pair."""
    for name, output in outputs.items():
        value, description = output if isinstance(output, tuple) else (output, None)
        cdk.CfnOutput(stack, name, value=value, export_name=f"{stack.stack_name}-{name}",
                      description=description)


def asset(name: str) -> lambda_.Code:
    """Function code from assets/<name>."""
    return lambda_.Code.from_asset(str(_ASSETS / name))


def function(scope, construct_id: str, code: str, runtime: lambda_.Runtime = NODE20,
             handler: str = "index.handler", **kwargs) -> lambda_.Function:
    """A function whose code is assets/<code>."""
    return lambda_.Function(scope, construct_id, code=asset(code), runtime=runtime,
                            handler=handler, **kwargs)


def make_vpc(scope, construct_id: str, *subnets: tuple[str, ec2.SubnetType],
             cidr: str | None = None, max_azs: int | None = 2, nat_gateways: int = 0,
             **kwargs) -> ec2.Vpc:
    """A VPC of /24 subnets, each a (name, type) pair, in two zones and without NAT unless given."""
    return ec2.Vpc(scope, construct_id, max_azs=max_azs, nat_gateways=nat_gateways,
                   ip_addresses=ec2.IpAddresses.cidr(cidr) if cidr else None,
                   subnet_configuration=[
                       ec2.SubnetConfiguration(cidr_mask=24, name=name, subnet_type=kind)
                       for name, kind in subnets],
                   **kwargs)


def destroy(*constructs) -> None:
    """Each construct is deleted with its stack."""
    for construct in constructs:
        construct.apply_removal_policy(DESTROY)


def harden_auto_delete(stack: cdk.Stack, bucket: s3.IBucket) -> None:
    """Identity-based grants for the auto-delete handler, independent of the bucket policy."""
    provider = stack.node.try_find_child("Custom::S3AutoDeleteObjectsCustomResourceProvider")
    if provider is not None:
        provider.add_to_role_policy({
            "Effect": "Allow",
            "Action": ["s3:GetBucket*", "s3:List*", "s3:DeleteObject*", "s3:PutBucketPolicy"],
            "Resource": [bucket.bucket_arn, f"{bucket.bucket_arn}/*"],
        })


def auto_delete_of(bucket: s3.Bucket) -> cdk.CfnResource:
    """The bucket's auto-delete custom resource: a writer depends on it to be deleted first."""
    return bucket.node.find_child("AutoDeleteObjectsCustomResource")


def private_api(scope, construct_id: str, **kwargs) -> apigateway.RestApi:
    """A REST API without a deployment, so no stage is reachable; TestInvokeMethod drives it."""
    return apigateway.RestApi(scope, construct_id, deploy=False, **kwargs)


def api_key_plan(scope, prefix: str, key_id: str, plan_id: str, plan_name: str | None,
                 throttle: bool = True) -> apigateway.ApiKey:
    """An API key in a usage plan; the plan has no stage to bind, as the API has none."""
    key = apigateway.ApiKey(scope, key_id)
    plan = apigateway.UsagePlan(
        scope, plan_id,
        name=f"{prefix}-{plan_name}" if plan_name else None,
        throttle=apigateway.ThrottleSettings(rate_limit=10, burst_limit=5) if throttle else None,
    )
    plan.add_api_key(key)
    return key


def app_roles(s: cdk.Stack, prefix: str) -> None:
    account_id = s.account

    vectors_read_only = iam.ManagedPolicy(
        s, "S3VectorsReadOnlyAccess",
        description="Read-only access to S3 Vectors operations",
        statements=[iam.PolicyStatement(
            sid="AllowS3VectorsReadOnlyAccess",
            effect=iam.Effect.ALLOW,
            actions=[
                "s3vectors:ListVectors", "s3vectors:GetVectors", "s3vectors:GetIndex",
                "s3vectors:GetVectorBucket", "s3vectors:GetVectorBucketPolicy",
                "s3vectors:ListIndexes", "s3vectors:ListTagsForResource",
                "s3vectors:ListVectorBuckets", "s3vectors:QueryVectors",
            ],
            resources=["*"],
        )],
    )
    readonly = iam.Role(
        s, "ApplicationReadOnlyRole",
        role_name=f"{prefix}-app-readonly",
        assumed_by=iam.AccountPrincipal(account_id),
        managed_policies=[
            iam.ManagedPolicy.from_aws_managed_policy_name("ReadOnlyAccess"),
            iam.ManagedPolicy.from_aws_managed_policy_name("AmazonS3TablesReadOnlyAccess"),
            vectors_read_only,
        ],
    )
    # The administrative role reads; it never holds write or administrator access.
    admin = iam.Role(
        s, "ApplicationAdminRole",
        role_name=f"{prefix}-app-admin",
        assumed_by=iam.AccountPrincipal(account_id),
        managed_policies=[
            iam.ManagedPolicy.from_aws_managed_policy_name("ReadOnlyAccess"),
        ],
    )
    # Bedrock's service role: nothing in the estate invokes a model, so it holds no policy.
    bedrock = iam.Role(
        s, "BedrockServiceAccessRole",
        role_name=f"{prefix}-bedrock-access",
        assumed_by=iam.ServicePrincipal("bedrock.amazonaws.com"),
    )
    exports(
        s,
        ReadOnlyRoleName=readonly.role_name,
        AdminRoleName=admin.role_name,
        BedrockRoleName=bedrock.role_name,
    )


def lambda_cron(s: cdk.Stack, prefix: str) -> None:
    fn = function(s, "CronLambdaFunction", "lambda-cron", function_name=f"{prefix}-cron",
                  runtime=lambda_.Runtime.PYTHON_3_12, handler="index.main",
                  timeout=Duration.seconds(30),
                  description="Lambda function triggered by EventBridge cron schedule")
    rule = events.Rule(
        s, "CronRule",
        rule_name=f"{prefix}-cron-rule",
        description="EventBridge rule to trigger Lambda on weekdays at 6pm UTC",
        schedule=events.Schedule.expression("cron(0 18 ? * MON-FRI *)"),
        enabled=True,
    )
    rule.add_target(targets.LambdaFunction(fn))
    exports(
        s,
        FunctionName=(fn.function_name, "Name of the cron-triggered Lambda function"),
        FunctionArn=(fn.function_arn, "ARN of the cron-triggered Lambda function"),
        RuleName=(rule.rule_name, "Name of the EventBridge cron rule"),
        RuleArn=(rule.rule_arn, "ARN of the EventBridge cron rule"),
        ScheduleExpression=("cron(0 18 ? * MON-FRI *)",
                            "Cron schedule expression for the EventBridge rule"),
    )


_HELPER_INDEX_JS = """const layerFunction = function () {
    return 'Hello From Helper Layer!';
};

module.exports = { layerFunction };
"""


def _materialize_helper_layer() -> str:
    """The layer payload at nodejs/node_modules/helper/, written at synth time."""
    root = Path(tempfile.mkdtemp(prefix="lambda-layer-helper-"))
    helper = root / "nodejs" / "node_modules" / "helper"
    helper.mkdir(parents=True)
    (helper / "index.js").write_text(_HELPER_INDEX_JS)
    (helper / "package.json").write_text(json.dumps({
        "name": "helper", "version": "1.0.0", "description": "Helper layer module",
        "main": "index.js",
    }, indent=2))
    return str(root)


def lambda_layer(s: cdk.Stack, prefix: str) -> None:
    layer = lambda_.LayerVersion(
        s, "HelperLayer",
        code=lambda_.Code.from_asset(_materialize_helper_layer()),
        description="Common helper utility",
        compatible_runtimes=[lambda_.Runtime.NODEJS_LATEST],
        removal_policy=DESTROY,
    )
    fn = function(s, "LambdaFunction", "lambda-layer-handler", function_name=f"{prefix}-layer-fn",
                  runtime=lambda_.Runtime.NODEJS_LATEST, layers=[layer])
    destroy(fn)
    exports(
        s,
        FunctionName=(fn.function_name, "Lambda function name"),
        FunctionArn=(fn.function_arn, "Lambda function ARN"),
        LayerArn=(layer.layer_version_arn, "Helper layer version ARN"),
    )


def job_poller(s: cdk.Stack, prefix: str) -> None:
    submit_fn = function(s, "SubmitJobFunction", "stepfunctions-submit-job",
                         function_name=f"{prefix}-submit-job", runtime=lambda_.Runtime.PYTHON_3_12,
                         handler="index.main", timeout=Duration.seconds(30),
                         description="Lambda function to submit a job")
    check_fn = function(s, "CheckStatusFunction", "stepfunctions-check-status",
                        function_name=f"{prefix}-check-status", runtime=lambda_.Runtime.PYTHON_3_12,
                        handler="index.main", timeout=Duration.seconds(30),
                        description="Lambda function to check job status")
    submit = tasks.LambdaInvoke(s, "SubmitJob", lambda_function=submit_fn, output_path="$.Payload")
    wait = sfn.Wait(s, "Wait30Seconds", time=sfn.WaitTime.duration(Duration.seconds(30)))
    check = tasks.LambdaInvoke(s, "CheckStatus", lambda_function=check_fn, output_path="$.Payload")
    failed = sfn.Fail(s, "JobFailed", cause="AWS Batch Job Failed",
                      error="DescribeJob returned FAILED")
    final = tasks.LambdaInvoke(s, "GetFinalJobStatus", lambda_function=check_fn,
                               output_path="$.Payload")
    definition = submit.next(wait).next(check).next(
        sfn.Choice(s, "JobComplete")
        .when(sfn.Condition.string_equals("$.status", "FAILED"), failed)
        .when(sfn.Condition.string_equals("$.status", "SUCCEEDED"), final)
        .otherwise(wait))
    machine = sfn.StateMachine(
        s, "JobPollerStateMachine",
        state_machine_name=f"{prefix}-job-poller",
        definition_body=sfn.DefinitionBody.from_chainable(definition),
        timeout=Duration.seconds(300),
        removal_policy=DESTROY,
    )
    rule = events.Rule(
        s, "JobPollerCronRule",
        rule_name=f"{prefix}-job-poller-rule",
        description="EventBridge rule to trigger job poller state machine on weekdays",
        schedule=events.Schedule.expression("cron(0 18 ? * MON-FRI *)"),
        enabled=True,
    )
    rule.add_target(targets.SfnStateMachine(machine))
    exports(
        s,
        StateMachineName=(machine.state_machine_name, "Name of the job poller state machine"),
        StateMachineArn=(machine.state_machine_arn, "ARN of the job poller state machine"),
        SubmitJobFunctionName=(submit_fn.function_name, "Name of the submit job Lambda function"),
        CheckStatusFunctionName=(check_fn.function_name,
                                 "Name of the check status Lambda function"),
        RuleName=(rule.rule_name, "Name of the EventBridge cron rule"),
        StateMachineTimeout=("300", "Timeout in seconds for the state machine execution"),
    )


def rekognition(s: cdk.Stack, prefix: str) -> None:
    bucket = s3.Bucket(s, "ImageBucket", removal_policy=DESTROY,
                       auto_delete_objects=True,
                       block_public_access=s3.BlockPublicAccess.BLOCK_ALL)
    table = dynamodb.Table(
        s, "LabelsTable",
        partition_key=dynamodb.Attribute(name="image_name",
                                         type=dynamodb.AttributeType.STRING),
        removal_policy=DESTROY,
    )
    fn = function(s, "RekognitionFunction", "rekognition-s3-handler",
                  environment={"BUCKET_NAME": bucket.bucket_name, "TABLE_NAME": table.table_name},
                  timeout=Duration.seconds(60))
    fn.add_to_role_policy(iam.PolicyStatement(actions=["rekognition:DetectLabels"],
                                              resources=["*"]))
    table.grant_read_write_data(fn)
    bucket.grant_read(fn)
    for suffix in (".jpg", ".jpeg", ".png"):
        bucket.add_event_notification(s3.EventType.OBJECT_CREATED,
                                      s3n.LambdaDestination(fn),
                                      s3.NotificationKeyFilter(suffix=suffix))
    exports(
        s,
        BucketName=(bucket.bucket_name, "S3 bucket for image uploads"),
        BucketArn=(bucket.bucket_arn, "ARN of the image upload bucket"),
        TableName=(table.table_name, "DynamoDB table for Rekognition labels"),
        TableArn=(table.table_arn, "ARN of the labels DynamoDB table"),
        FunctionName=(fn.function_name, "Rekognition Lambda function name"),
        FunctionArn=(fn.function_arn, "ARN of the Rekognition Lambda function"),
        SupportedImageFormats=(".jpg,.jpeg,.png", "Supported image formats for Rekognition"),
        MaxLabels=("10", "Maximum number of labels returned by Rekognition"),
        MinConfidence=("70", "Minimum confidence threshold for Rekognition labels"),
    )


def dns_firewall(s: cdk.Stack, prefix: str) -> None:
    vpc = make_vpc(s, "FirewallVpc", ("Public", PUBLIC), vpc_name=f"{prefix}-dnsfw-vpc",
                   cidr="10.0.0.0/16")
    destroy(vpc)
    log_group = logs.LogGroup(s, "DNSQueryLogGroup",
                              log_group_name=f"{prefix}-dns-query-logging",
                              retention=logs.RetentionDays.ONE_WEEK,
                              removal_policy=DESTROY)
    query_logging = route53resolver.CfnResolverQueryLoggingConfig(
        s, "ResolverQueryLoggingConfig",
        # The ARN Route 53 Resolver stores carries no ':*' suffix.
        destination_arn=cdk.Fn.select(0, cdk.Fn.split(":*", log_group.log_group_arn)),
        name=f"{prefix}-query-logging",
    )
    route53resolver.CfnResolverQueryLoggingConfigAssociation(
        s, "ResolverQueryLoggingConfigAssociation",
        resolver_query_log_config_id=query_logging.attr_id,
        resource_id=vpc.vpc_id,
    )
    blocked = route53resolver.CfnFirewallDomainList(
        s, "BlockedDomainList", name=f"{prefix}-blocked-domains",
        domains=["test.example.com", "test1.example.com"])
    allowed = route53resolver.CfnFirewallDomainList(
        s, "AllowedDomainList", name=f"{prefix}-allowed-domains", domains=["*"])
    rule_group = route53resolver.CfnFirewallRuleGroup(
        s, "FirewallRuleGroup",
        name=f"{prefix}-dnsfw-rules",
        firewall_rules=[
            route53resolver.CfnFirewallRuleGroup.FirewallRuleProperty(
                action="BLOCK", block_response="NXDOMAIN",
                firewall_domain_list_id=blocked.attr_id, priority=10),
            route53resolver.CfnFirewallRuleGroup.FirewallRuleProperty(
                action="ALLOW", firewall_domain_list_id=allowed.attr_id, priority=20),
        ],
    )
    association = route53resolver.CfnFirewallRuleGroupAssociation(
        s, "FirewallRuleGroupAssociation",
        firewall_rule_group_id=rule_group.attr_id,
        vpc_id=vpc.vpc_id,
        priority=101,
        # DISABLED so a stack delete can disassociate it.
        mutation_protection="DISABLED",
        name=f"{prefix}-dnsfw-assoc",
    )
    exports(
        s,
        VpcId=(vpc.vpc_id, "ID of the VPC with DNS Firewall"),
        VpcCidr=("10.0.0.0/16", "CIDR block of the VPC"),
        LogGroupName=(log_group.log_group_name,
                      "Name of the CloudWatch Log Group for DNS query logging"),
        BlockedDomains=("test.example.com,test1.example.com",
                        "Comma-separated list of blocked domains"),
        FirewallRuleGroupId=(rule_group.attr_id, "ID of the DNS Firewall Rule Group"),
        FirewallRuleGroupAssociationId=(association.attr_id,
                                        "ID of the DNS Firewall Rule Group Association"),
        MutationProtection=("DISABLED",
                            "Mutation protection status for the firewall rule group association"),
        BlockAction=("NXDOMAIN", "Block response action for blocked domains"),
    )


def ssm_doc_assoc(s: cdk.Stack, prefix: str) -> None:
    # The instance sits in a private subnet and reaches Systems Manager through the NAT.
    vpc = make_vpc(s, "SsmVpc", ("Public", PUBLIC), ("Private", PRIVATE),
                   vpc_name=f"{prefix}-ssm-vpc", max_azs=1, nat_gateways=1)
    destroy(vpc)
    role = iam.Role(
        s, "SsmInstanceRole",
        role_name=f"{prefix}-ssm-instance",
        assumed_by=iam.ServicePrincipal("ec2.amazonaws.com"),
        managed_policies=[
            iam.ManagedPolicy.from_aws_managed_policy_name("AmazonSSMManagedInstanceCore")],
    )
    destroy(role)
    instance = ec2.Instance(
        s, "SsmManagedInstance",
        vpc=vpc,
        role=role,
        instance_type=ec2.InstanceType.of(ec2.InstanceClass.T3, ec2.InstanceSize.NANO),
        machine_image=ec2.MachineImage.latest_amazon_linux2023(),
        instance_name=f"{prefix}-ssm-instance",
        vpc_subnets=ec2.SubnetSelection(subnet_type=PRIVATE),
        require_imdsv2=True,
    )
    destroy(instance)
    # The association targets this tag; its value is this estate's, so no other
    # instance in the account matches it.
    target_value = f"Development-{prefix}"
    Tags.of(instance).add("Environment", target_value)
    document = ssm.CfnDocument(
        s, "TimestampDocument",
        name=f"{prefix}-WriteTimeToFile",
        document_type="Command",
        content={
            "schemaVersion": "2.2",
            "description": "Write current timestamp to a new file",
            "parameters": {
                "DirectoryPath": {
                    "type": "String",
                    "description": "Directory where the time files will be written",
                    "default": "/tmp/time_logs",
                },
            },
            "mainSteps": [{
                "action": "aws:runShellScript",
                "name": "writeTimeToNewFile",
                "inputs": {
                    "runCommand": [
                        "mkdir -p {{DirectoryPath}}",
                        'TIMESTAMP=$(date +"%Y%m%d_%H%M%S")',
                        'FILENAME="time_$TIMESTAMP.txt"',
                        'FILEPATH="{{DirectoryPath}}/$FILENAME"',
                        'echo "Creating new time file: $FILEPATH"',
                        "date > $FILEPATH",
                        'echo "Current time written to $FILEPATH: $(cat $FILEPATH)"',
                        'echo "Total files in directory: $(ls -1 {{DirectoryPath}} | wc -l)"',
                        'echo "Operation completed on $(hostname)"',
                    ],
                },
            }],
        },
    )
    association = ssm.CfnAssociation(
        s, "TimestampAssociation",
        name=document.name,
        association_name=f"{prefix}-timestamp-assoc",
        schedule_expression="rate(30 minutes)",
        targets=[ssm.CfnAssociation.TargetProperty(key="tag:Environment",
                                                   values=[target_value])],
        parameters={"DirectoryPath": ["/opt/aws/time_records"]},
    )
    association.add_dependency(document)
    exports(
        s,
        DocumentName=(document.name, "Name of the SSM document"),
        AssociationId=(association.attr_association_id, "ID of the SSM association"),
        InstanceId=(instance.instance_id, "ID of the EC2 instance managed by SSM"),
        InstanceType=("t3.nano", "Instance type of the EC2 instance"),
        ScheduleExpression=("rate(30 minutes)", "Schedule expression for the SSM association"),
        TargetTagKey=("Environment", "Tag key used to target instances for the SSM association"),
        TargetTagValue=(target_value, "Tag value used to target instances for the SSM association"),
    )


def s3_sns_chain(s: cdk.Stack, prefix: str) -> None:
    dlq = sqs.Queue(s, "CsvUploadDeadLetterQueue",
                    queue_name=f"{prefix}-CsvUploadDeadLetterQueue",
                    retention_period=Duration.days(7))
    destroy(dlq)
    queue = sqs.Queue(s, "CsvUploadQueue", queue_name=f"{prefix}-CsvUploadQueue",
                      visibility_timeout=Duration.seconds(30),
                      dead_letter_queue=sqs.DeadLetterQueue(queue=dlq, max_receive_count=1))
    destroy(queue)
    topic = sns.Topic(s, "CsvUploadTopic", topic_name=f"{prefix}-CsvUploadTopic")
    destroy(topic)
    topic.add_subscription(sns_subscriptions.SqsSubscription(queue, raw_message_delivery=True))
    bucket = s3.Bucket(s, "CsvUploadBucket", removal_policy=DESTROY,
                       auto_delete_objects=True,
                       block_public_access=s3.BlockPublicAccess.BLOCK_ALL)
    bucket.add_event_notification(s3.EventType.OBJECT_CREATED_PUT, s3n.SnsDestination(topic),
                                  s3.NotificationKeyFilter(suffix=".csv"))
    processor = function(s, "CsvProcessorFunction", "s3-csv-processor")
    destroy(processor)
    processor.add_event_source(event_sources.SqsEventSource(queue))
    exports(
        s,
        BucketName=(bucket.bucket_name, "S3 bucket for CSV uploads"),
        TopicArn=(topic.topic_arn, "SNS topic ARN for CSV upload notifications"),
        TopicName=(topic.topic_name, "SNS topic name"),
        QueueUrl=(queue.queue_url, "SQS queue URL for CSV processing"),
        QueueArn=(queue.queue_arn, "SQS queue ARN"),
        QueueName=(queue.queue_name, "SQS queue name"),
        DeadLetterQueueUrl=(dlq.queue_url, "Dead letter queue URL"),
        DeadLetterQueueArn=(dlq.queue_arn, "Dead letter queue ARN"),
        FunctionName=(processor.function_name, "CSV processor Lambda function name"),
        EventSuffix=(".csv", "File suffix that triggers the event chain"),
        MaxReceiveCount=("1", "Max receive count before messages go to DLQ"),
    )


def s3_event_notif(s: cdk.Stack, prefix: str) -> None:
    bucket = s3.Bucket(s, "EventNotificationBucket", removal_policy=DESTROY,
                       auto_delete_objects=True,
                       block_public_access=s3.BlockPublicAccess.BLOCK_ALL,
                       encryption=s3.BucketEncryption.S3_MANAGED, enforce_ssl=True)
    manager = function(s, "NotificationManagerFunction", "s3-notification-manager",
                       timeout=Duration.seconds(300))
    manager.add_to_role_policy(iam.PolicyStatement(
        actions=["s3:GetBucketNotification", "s3:PutBucketNotification"],
        effect=iam.Effect.ALLOW, resources=[bucket.bucket_arn]))
    provider = cr.Provider(s, "NotificationManagerProvider", on_event_handler=manager)

    queue = sqs.Queue(s, "S3EventQueue", retention_period=Duration.days(14), enforce_ssl=True)
    destroy(queue)
    queue.grant(
        iam.ServicePrincipal("s3.amazonaws.com", conditions={
            "ArnLike": {"aws:SourceArn": bucket.bucket_arn}}),
        "sqs:SendMessage", "sqs:GetQueueAttributes", "sqs:GetQueueUrl")
    notification_a = cdk.CustomResource(
        s, "SampleBucketNotificationA",
        service_token=provider.service_token,
        properties={
            "BucketName": bucket.bucket_name,
            "NotificationConfiguration": {"QueueConfigurations": [{
                "Id": "SampleQueueNotification",
                "Events": ["s3:ObjectCreated:*"],
                "Filter": {"Key": {"FilterRules": [
                    {"Name": "prefix", "Value": "CategoryA/"}]}},
                "QueueArn": queue.queue_arn,
            }]},
        },
    )

    topic = sns.Topic(s, "S3EventTopic")
    destroy(topic)
    topic.grant_publish(iam.ServicePrincipal("s3.amazonaws.com", conditions={
        "ArnLike": {"aws:SourceArn": bucket.bucket_arn}}))
    notification_b = cdk.CustomResource(
        s, "SampleBucketNotificationB",
        service_token=provider.service_token,
        properties={
            "BucketName": bucket.bucket_name,
            "NotificationConfiguration": {"TopicConfigurations": [{
                "Id": "SampleSnsNotification",
                "Events": ["s3:ObjectCreated:*"],
                "Filter": {"Key": {"FilterRules": [
                    {"Name": "prefix", "Value": "CategoryB/"}]}},
                "TopicArn": topic.topic_arn,
            }]},
        },
    )
    # Each handler reads, merges and writes the whole configuration, so the two run in turn.
    notification_b.node.add_dependency(notification_a)
    # S3 validates every destination a configuration write names, so both notifications are
    # removed before the queue and topic policies that admit S3.
    for notification in (notification_a, notification_b):
        notification.node.add_dependency(queue, topic)
    exports(
        s,
        BucketName=(bucket.bucket_name, "S3 bucket name"),
        BucketArn=(bucket.bucket_arn, "S3 bucket ARN"),
        QueueUrl=(queue.queue_url, "SQS queue URL"),
        QueueArn=(queue.queue_arn, "SQS queue ARN"),
        QueueName=(queue.queue_name, "SQS queue name"),
        TopicArn=(topic.topic_arn, "SNS topic ARN"),
        TopicName=(topic.topic_name, "SNS topic name"),
        FunctionName=(manager.function_name, "Lambda function name"),
        NotificationManagerFunctionArn=(manager.function_arn,
                                        "Notification manager Lambda function ARN"),
    )


def _camel(value):
    """``value`` with every dict key in camelCase, the shape jsii reads a struct literal in."""
    if isinstance(value, dict):
        return {re.sub(r"_([a-z])", lambda m: m.group(1).upper(), k): _camel(v)
                for k, v in value.items()}
    if isinstance(value, list):
        return [_camel(v) for v in value]
    return value


def _plain(value: str) -> dict:
    return {"message": {"plain_text_message": {"value": value}}}


def _required_slot(name: str, slot_type: str, prompt: str) -> dict:
    return {
        "name": name,
        "description": "something",
        "slot_type_name": slot_type,
        "value_elicitation_setting": {
            "slot_constraint": "Required",
            "prompt_specification": {
                "message_groups_list": [_plain(prompt)],
                "max_retries": 3,
                "allow_interrupt": False,
            },
        },
    }


def _confirmation(prompt: str, allow_decline_interrupt: bool) -> dict:
    return {
        "prompt_specification": {
            "message_groups_list": [_plain(prompt)],
            "max_retries": 3,
            "allow_interrupt": False,
        },
        "declination_response": {
            "message_groups_list": [
                _plain("Okay, I have cancelled your reservation in progress.")],
            "allow_interrupt": allow_decline_interrupt,
        },
    }


def lex_bot(s: cdk.Stack, prefix: str) -> None:
    # The bot's runtime role may only voice responses and detect sentiment.
    runtime_role = iam.Role(s, "BotRuntimeRole",
                            assumed_by=iam.ServicePrincipal("lexv2.amazonaws.com"))
    runtime_role.add_to_policy(iam.PolicyStatement(
        actions=["polly:SynthesizeSpeech", "comprehend:DetectSentiment"], resources=["*"]))
    bot_name = f"{prefix}-BookTrip"
    bot = lex.CfnBot(
        s, "BookTripTemplateBot",
        role_arn=runtime_role.role_arn,
        name=bot_name,
        data_privacy={"ChildDirected": False},
        idle_session_ttl_in_seconds=300,
        description="How to create a BookTrip bot with CDK",
        auto_build_bot_locales=False,
        bot_locales=_camel([{
            "locale_id": "en_US",
            "description": "Book a trip bot Locale",
            "nlu_confidence_threshold": 0.40,
            "voice_settings": {"voice_id": "Ivy"},
            "slot_types": [
                {
                    "name": "CarTypeValues",
                    "description": "Slot Type description",
                    "slot_type_values": [
                        {"sample_value": {"value": v}}
                        for v in ("economy", "standard", "midsize", "full size", "luxury",
                                  "minivan")
                    ],
                    "value_selection_setting": {"resolution_strategy": "ORIGINAL_VALUE"},
                },
                {
                    "name": "RoomTypeValues",
                    "description": "Slot Type description",
                    "slot_type_values": [
                        {"sample_value": {"value": v}} for v in ("queen", "king", "deluxe")
                    ],
                    "value_selection_setting": {"resolution_strategy": "ORIGINAL_VALUE"},
                },
            ],
            "intents": [
                {
                    "name": "BookCar",
                    "description": "Intent to book a car on StayBooker",
                    "sample_utterances": [{"utterance": u} for u in (
                        "Book a car", "Reserve a car", "Make a car reservation")],
                    "slot_priorities": [
                        {"priority": 4, "slot_name": "DriverAge"},
                        {"priority": 1, "slot_name": "PickUpCity"},
                        {"priority": 3, "slot_name": "ReturnDate"},
                        {"priority": 5, "slot_name": "CarType"},
                        {"priority": 2, "slot_name": "PickUpDate"},
                    ],
                    "intent_confirmation_setting": _confirmation(
                        "Okay, I have you down for a {CarType} rental in {PickUpCity} from "
                        "{PickUpDate} to {ReturnDate}.  Should I book the reservation?",
                        False),
                    "slots": [
                        _required_slot("PickUpCity", "AMAZON.City",
                                       "In what city do you need to rent a car?"),
                        _required_slot("PickUpDate", "AMAZON.Date",
                                       "What day do you want to start your rental?"),
                        _required_slot("ReturnDate", "AMAZON.Date",
                                       "What day do you want to return the car?"),
                        _required_slot("DriverAge", "AMAZON.Number",
                                       "How old is the driver for this rental?"),
                        _required_slot("CarType", "CarTypeValues",
                                       "What type of car would you like to rent?  Our most "
                                       "popular options are economy, midsize, and luxury"),
                    ],
                },
                {
                    "name": "BookHotel",
                    "description": "Intent to book a hotel on StayBooker",
                    "sample_utterances": [{"utterance": u} for u in (
                        "Book a hotel", "I want a make hotel reservations",
                        "Book a {Nights} night stay in {Location}")],
                    "intent_confirmation_setting": _confirmation(
                        "Okay, I have you down for a {Nights} night stay in {Location} "
                        "starting {CheckInDate}.  Shall I book the reservation?", True),
                    "slot_priorities": [
                        {"priority": 4, "slot_name": "RoomType"},
                        {"priority": 1, "slot_name": "Location"},
                        {"priority": 3, "slot_name": "Nights"},
                        {"priority": 2, "slot_name": "CheckInDate"},
                    ],
                    "slots": [
                        _required_slot("Location", "AMAZON.City",
                                       "What city will you be staying in?"),
                        _required_slot("CheckInDate", "AMAZON.Date",
                                       "What day do you want to check in?"),
                        _required_slot("Nights", "AMAZON.Number",
                                       "How many nights will you be staying?"),
                        _required_slot("RoomType", "RoomTypeValues",
                                       "What type of room would you like, queen, king or "
                                       "deluxe?"),
                    ],
                },
                {
                    "name": "FallbackIntent",
                    "description": "Default intent when no other intent matches",
                    "parent_intent_signature": "AMAZON.FallbackIntent",
                },
            ],
        }]),
    )
    version = lex.CfnBotVersion(
        s, "BookTripBotVersionWithCFN",
        bot_id=bot.ref,
        bot_version_locale_specification=_camel([{
            "locale_id": "en_US",
            "bot_version_locale_details": {"source_bot_version": "DRAFT"},
        }]),
        description="BookTrip Version",
    )
    alias = lex.CfnBotAlias(
        s, "FirstBotAliasWithCFN",
        bot_id=bot.ref,
        bot_alias_name="BookTripVersion1Alias",
        bot_version=version.attr_bot_version,
        bot_alias_locale_settings=_camel([{
            "locale_id": "en_US",
            "bot_alias_locale_setting": {"enabled": True},
        }]),
        sentiment_analysis_settings={"DetectSentiment": True},
    )
    exports(
        s,
        BotId=(bot.ref, "Lex Bot ID"),
        BotName=(bot_name, "Lex Bot name"),
        BotAliasId=(alias.attr_bot_alias_id, "Lex Bot Alias ID"),
        BotLocale=("en_US", "Lex Bot locale"),
        NluThreshold=("0.40", "NLU confidence threshold"),
        IntentNames=("BookCar,BookHotel", "Comma-separated list of intent names"),
        SentimentAnalysisEnabled=("true", "Whether sentiment analysis is enabled on the bot alias"),
    )


def api_token_auth(s: cdk.Stack, prefix: str) -> None:
    logs.LogGroup(s, "ApiGatewayAuthLambdaLogGroup",
                  log_group_name=f"{prefix}-apigateway-auth-lambda",
                  retention=logs.RetentionDays.ONE_WEEK, removal_policy=DESTROY)
    operational = function(s, "OperationalFunction", "apigateway-token-operational")
    destroy(operational)
    authorizer_fn = function(s, "AuthorizerFunction", "apigateway-token-authorizer")
    destroy(authorizer_fn)
    authorizer = apigateway.TokenAuthorizer(s, "TokenAuthorizer", handler=authorizer_fn)
    api = apigateway.LambdaRestApi(s, "AuthApi", handler=operational, deploy=False, proxy=False)
    api.root.add_resource("health").add_method(
        "GET", apigateway.LambdaIntegration(operational), authorizer=authorizer,
        authorization_type=apigateway.AuthorizationType.CUSTOM)
    exports(
        s,
        ApiId=(api.rest_api_id, "API Gateway REST API ID"),
        AuthorizerFunctionName=(authorizer_fn.function_name, "Authorizer Lambda function name"),
        OperationalFunctionName=(operational.function_name, "Operational Lambda function name"),
        AuthorizerType=("TOKEN", "Type of API Gateway authorizer"),
    )


def cognito_api(s: cdk.Stack, prefix: str) -> None:
    pool = cognito.UserPool(s, "UserPool", sign_in_aliases=cognito.SignInAliases(email=True),
                            self_sign_up_enabled=False, removal_policy=DESTROY)
    hello = function(s, "HelloFunction", "cognito-hello")
    destroy(hello)
    api = apigateway.LambdaRestApi(s, "HelloApi", handler=hello, deploy=False, proxy=False)
    authorizer = apigateway.CognitoUserPoolsAuthorizer(
        s, "CognitoAuthorizer", authorizer_name="CognitoAuthorizer",
        cognito_user_pools=[pool], identity_source="method.request.header.Authorization")
    api.root.add_resource("HELLO").add_method(
        "GET", apigateway.LambdaIntegration(hello),
        authorization_type=apigateway.AuthorizationType.COGNITO, authorizer=authorizer)
    exports(
        s,
        ApiId=(api.rest_api_id, "API Gateway REST API ID"),
        UserPoolId=(pool.user_pool_id, "Cognito User Pool ID"),
        UserPoolArn=(pool.user_pool_arn, "Cognito User Pool ARN"),
        AuthorizerType=("COGNITO_USER_POOLS", "Type of API Gateway authorizer"),
        FunctionName=(hello.function_name, "Lambda function name"),
        ResourcePath=("/HELLO", "API Gateway resource path"),
    )


def api_async_lambda(s: cdk.Stack, prefix: str) -> None:
    table = dynamodb.Table(s, "JobTable",
                           partition_key=dynamodb.Attribute(
                               name="jobId", type=dynamodb.AttributeType.STRING),
                           billing_mode=dynamodb.BillingMode.PAY_PER_REQUEST,
                           removal_policy=DESTROY)
    logs.LogGroup(s, "ApiAccessLogGroup", retention=logs.RetentionDays.ONE_WEEK,
                  removal_policy=DESTROY)
    processor = function(s, "JobProcessorFunction", "apigateway-async-job-processor",
                         environment={"JOB_TABLE": table.table_name}, timeout=Duration.seconds(30))
    table.grant_read_write_data(processor)
    api = private_api(s, "AsyncJobApi", rest_api_name=f"{prefix}-AsyncJobService",
                      description="API Gateway with async Lambda invocation and DynamoDB "
                                  "integration",
                      default_method_options=apigateway.MethodOptions(api_key_required=True))
    key = api_key_plan(s, prefix, "AsyncJobApiKey", "AsyncJobUsagePlan", "AsyncJobUsagePlan")
    job = api.root.add_resource("job")
    job.add_method(
        "POST",
        apigateway.LambdaIntegration(
            processor,
            proxy=False,
            request_parameters={
                "integration.request.header.X-Amz-Invocation-Type": "'Event'"},
            request_templates={"application/json": (
                '{\n            "jobId": "$context.requestId",\n'
                "            \"body\": $input.json('$')\n          }")},
            integration_responses=[
                apigateway.IntegrationResponse(
                    status_code="200",
                    response_templates={
                        "application/json": '{"jobId": "$context.requestId"}'}),
                apigateway.IntegrationResponse(
                    status_code="500",
                    response_templates={"application/json": (
                        '{\n                "error": "An error occurred while processing '
                        'the request.",\n                "details": '
                        '"$context.integrationErrorMessage"\n              }')}),
            ],
        ),
        method_responses=[apigateway.MethodResponse(status_code="200"),
                          apigateway.MethodResponse(status_code="500")],
    )
    dynamo_role = iam.Role(s, "ApiGwDynamoRole",
                           assumed_by=iam.ServicePrincipal("apigateway.amazonaws.com"))
    table.grant_read_data(dynamo_role)
    job.add_resource("{jobId}").add_method(
        "GET",
        apigateway.AwsIntegration(
            service="dynamodb",
            action="GetItem",
            options=apigateway.IntegrationOptions(
                credentials_role=dynamo_role,
                request_templates={"application/json": (
                    '{\n              "TableName": "' + table.table_name + '",\n'
                    '              "Key": {\n                "jobId": {\n'
                    "                  \"S\": \"$input.params('jobId')\"\n"
                    "                }\n              }\n            }")},
                integration_responses=[
                    apigateway.IntegrationResponse(
                        status_code="200",
                        response_templates={"application/json": (
                            "{\n                \"jobId\": \"$input.path('$.Item.jobId.S')\",\n"
                            "                \"status\": \"$input.path('$.Item.status.S')\",\n"
                            "                \"createdAt\": "
                            "\"$input.path('$.Item.createdAt.S')\"\n              }")}),
                    apigateway.IntegrationResponse(
                        status_code="404",
                        selection_pattern='.*"Item":null.*',
                        response_templates={"application/json": '{"error": "Job not found"}'}),
                ],
            ),
        ),
        method_responses=[apigateway.MethodResponse(status_code="200"),
                          apigateway.MethodResponse(status_code="404")],
    )
    exports(
        s,
        ApiId=(api.rest_api_id, "API Gateway REST API ID"),
        ApiKeyId=(key.key_id, "API Key ID"),
        TableName=(table.table_name, "DynamoDB table name"),
        TableArn=(table.table_arn, "DynamoDB table ARN"),
        FunctionName=(processor.function_name, "Lambda function name"),
        PostResourcePath=("/job", "POST resource path"),
        GetResourcePath=("/job/{jobId}", "GET resource path"),
    )


def _add_cors_options(resource: apigateway.IResource) -> None:
    resource.add_method(
        "OPTIONS",
        apigateway.MockIntegration(
            integration_responses=[apigateway.IntegrationResponse(
                status_code="200",
                response_parameters={
                    "method.response.header.Access-Control-Allow-Headers": (
                        "'Content-Type,X-Amz-Date,Authorization,X-Api-Key,X-Amz-Security-Token,"
                        "X-Amz-User-Agent'"),
                    "method.response.header.Access-Control-Allow-Origin": "'*'",
                    "method.response.header.Access-Control-Allow-Credentials": "'false'",
                    "method.response.header.Access-Control-Allow-Methods": (
                        "'OPTIONS,GET,PUT,POST,DELETE'"),
                },
            )],
            passthrough_behavior=apigateway.PassthroughBehavior.NEVER,
            request_templates={"application/json": '{"statusCode": 200}'},
        ),
        api_key_required=False,
        method_responses=[apigateway.MethodResponse(
            status_code="200",
            response_parameters={
                "method.response.header.Access-Control-Allow-Headers": True,
                "method.response.header.Access-Control-Allow-Methods": True,
                "method.response.header.Access-Control-Allow-Credentials": True,
                "method.response.header.Access-Control-Allow-Origin": True,
            },
        )],
    )


def api_crud_ddb(s: cdk.Stack, prefix: str) -> None:
    primary_key = "itemId"
    table = dynamodb.Table(s, "ItemsTable",
                           partition_key=dynamodb.Attribute(
                               name=primary_key, type=dynamodb.AttributeType.STRING),
                           billing_mode=dynamodb.BillingMode.PAY_PER_REQUEST,
                           removal_policy=DESTROY)
    env = {"TABLE_NAME": table.table_name, "PRIMARY_KEY": primary_key}

    def crud_fn(construct: str, code: str) -> lambda_.Function:
        return function(s, construct, code, environment=env, timeout=Duration.seconds(30))

    get_one = crud_fn("GetOneFunction", "apigateway-crud-get-one")
    get_all = crud_fn("GetAllFunction", "apigateway-crud-get-all")
    create = crud_fn("CreateFunction", "apigateway-crud-create")
    update_one = crud_fn("UpdateOneFunction", "apigateway-crud-update-one")
    delete_one = crud_fn("DeleteOneFunction", "apigateway-crud-delete-one")
    table.grant_read_data(get_all)
    table.grant_read_data(get_one)
    table.grant_read_write_data(create)
    table.grant_read_write_data(update_one)
    table.grant_read_write_data(delete_one)
    api = private_api(s, "ItemsCrudApi", rest_api_name=f"{prefix}-ItemsCrudService",
                      description="CRUD API for items backed by DynamoDB",
                      default_method_options=apigateway.MethodOptions(api_key_required=True))
    key = api_key_plan(s, prefix, "ItemsCrudApiKey", "ItemsCrudUsagePlan", "ItemsCrudUsagePlan")
    items = api.root.add_resource("items")
    items.add_method("GET", apigateway.LambdaIntegration(get_all))
    items.add_method("POST", apigateway.LambdaIntegration(create))
    _add_cors_options(items)
    item = items.add_resource("{id}")
    item.add_method("GET", apigateway.LambdaIntegration(get_one))
    item.add_method("PATCH", apigateway.LambdaIntegration(update_one))
    item.add_method("DELETE", apigateway.LambdaIntegration(delete_one))
    _add_cors_options(item)
    exports(
        s,
        ApiId=(api.rest_api_id, "API Gateway REST API ID"),
        ApiKeyId=(key.key_id, "API Key ID"),
        TableName=(table.table_name, "DynamoDB table name"),
        TableArn=(table.table_arn, "DynamoDB table ARN"),
        GetOneFunctionName=(get_one.function_name, "GetOne Lambda function name"),
        GetAllFunctionName=(get_all.function_name, "GetAll Lambda function name"),
        CreateFunctionName=(create.function_name, "Create Lambda function name"),
        UpdateFunctionName=(update_one.function_name, "Update Lambda function name"),
        DeleteFunctionName=(delete_one.function_name, "Delete Lambda function name"),
        PrimaryKey=("itemId", "DynamoDB partition key name"),
    )


def api_widgets(s: cdk.Stack, prefix: str) -> None:
    bucket = s3.Bucket(s, "WidgetBucket", removal_policy=DESTROY,
                       auto_delete_objects=True,
                       block_public_access=s3.BlockPublicAccess.BLOCK_ALL,
                       encryption=s3.BucketEncryption.S3_MANAGED, enforce_ssl=True)
    handler = function(s, "WidgetHandlerFunction", "apigateway-widget-handler",
                       environment={"BUCKET": bucket.bucket_name}, timeout=Duration.seconds(30))
    bucket.grant_read_write(handler)
    api = private_api(s, "WidgetServiceApi", rest_api_name=f"{prefix}-WidgetService",
                      description="Widget service backed by S3",
                      default_method_options=apigateway.MethodOptions(api_key_required=True))
    key = api_key_plan(s, prefix, "WidgetServiceApiKey", "WidgetServiceUsagePlan",
                       "WidgetServiceUsagePlan")
    api.root.add_method("GET", apigateway.LambdaIntegration(
        handler, request_templates={"application/json": '{ "statusCode": "200" }'}))
    widget = api.root.add_resource("{id}")
    widget.add_method("POST", apigateway.LambdaIntegration(handler))
    widget.add_method("GET", apigateway.LambdaIntegration(handler))
    widget.add_method("DELETE", apigateway.LambdaIntegration(handler))
    exports(
        s,
        ApiId=(api.rest_api_id, "API Gateway REST API ID"),
        ApiKeyId=(key.key_id, "API Key ID"),
        BucketName=(bucket.bucket_name, "S3 widget bucket name"),
        BucketArn=(bucket.bucket_arn, "S3 widget bucket ARN"),
        FunctionName=(handler.function_name, "Lambda function name"),
        SupportedMethods=("GET /, POST|GET|DELETE /{id}", "Supported HTTP methods"),
    )


def api_parallel_sfn(s: cdk.Stack, prefix: str) -> None:
    vpc = make_vpc(s, "ParallelSfnVpc", ("Public", PUBLIC), ("PrivateIsolated", ISOLATED),
                   cidr="10.0.0.0/16")
    isolated = ec2.SubnetSelection(subnet_type=ISOLATED)
    hello = function(s, "HelloFunction", "apigateway-parallel-hello", vpc=vpc, vpc_subnets=isolated,
                     handler="index.main", timeout=Duration.seconds(30),
                     description="Hello World Lambda - instant response")
    sleepy = function(s, "SleepyFunction", "apigateway-parallel-sleepy", vpc=vpc,
                      vpc_subnets=isolated, handler="index.main", timeout=Duration.seconds(30),
                      description="Hello World Lambda - 5 second delay")
    parallel = sfn.Parallel(s, "ParallelExecution", result_path="$.CombinedOutput")
    parallel.branch(tasks.LambdaInvoke(s, "InvokeHello", lambda_function=hello))
    parallel.branch(tasks.LambdaInvoke(s, "InvokeSleepy", lambda_function=sleepy))
    merge = sfn.Pass(s, "MergeResults", parameters={
        "normal.$": "$.CombinedOutput[0].Payload.body",
        "fast.$": "$.CombinedOutput[1].Payload.body",
    })
    log_group = logs.LogGroup(s, "ParallelSfnLogGroup",
                              log_group_name=f"/aws/vendedlogs/states/{prefix}-parallel-sfn",
                              retention=logs.RetentionDays.ONE_WEEK,
                              removal_policy=DESTROY)
    machine = sfn.StateMachine(
        s, "ParallelStateMachine",
        definition_body=sfn.DefinitionBody.from_chainable(parallel.next(merge)),
        state_machine_type=sfn.StateMachineType.EXPRESS,
        timeout=Duration.minutes(5),
        removal_policy=DESTROY,
        logs=sfn.LogOptions(destination=log_group, level=sfn.LogLevel.ALL,
                            include_execution_data=True),
    )
    api = apigateway.StepFunctionsRestApi(
        s, "ParallelSfnApi",
        state_machine=machine,
        deploy=False,
        api_key_source_type=apigateway.ApiKeySourceType.HEADER,
        default_method_options=apigateway.MethodOptions(api_key_required=True),
    )
    key = api_key_plan(s, prefix, "ParallelSfnApiKey", "ParallelSfnUsagePlan",
                       "ParallelSfnUsagePlan")
    api.root.add_resource("messages").add_method("GET", None, api_key_required=True)
    exports(
        s,
        StateMachineName=(machine.state_machine_name, "Step Functions state machine name"),
        StateMachineArn=(machine.state_machine_arn, "Step Functions state machine ARN"),
        StateMachineType=("EXPRESS", "State machine type"),
        Lambda1FunctionName=(hello.function_name, "Hello World Lambda function name"),
        Lambda2FunctionName=(sleepy.function_name, "Sleepy Lambda function name"),
        ApiId=(api.rest_api_id, "API Gateway REST API ID"),
        ApiKeyId=(key.key_id, "API Key ID"),
        VpcId=(vpc.vpc_id, "VPC ID"),
    )


def api_websocket(s: cdk.Stack, prefix: str) -> None:
    table = dynamodb.Table(s, "ConnectionsTable",
                           partition_key=dynamodb.Attribute(
                               name="connectionId", type=dynamodb.AttributeType.STRING),
                           billing_mode=dynamodb.BillingMode.PAY_PER_REQUEST,
                           removal_policy=DESTROY)
    env = {"TABLE_NAME": table.table_name}

    def ws_fn(construct: str, code: str) -> lambda_.Function:
        fn = function(s, construct, code, environment=env, timeout=Duration.seconds(30))
        table.grant_read_write_data(fn)
        return fn

    on_connect = ws_fn("OnConnectFunction", "apigateway-ws-on-connect")
    on_disconnect = ws_fn("OnDisconnectFunction", "apigateway-ws-on-disconnect")
    send_message = ws_fn("SendMessageFunction", "apigateway-ws-send-message")
    ws_api = apigatewayv2.CfnApi(s, "WebSocketApi", name=f"{prefix}-WebSocketChat",
                                 protocol_type="WEBSOCKET",
                                 route_selection_expression="$request.body.action")
    invoke_role = iam.Role(s, "ApiGatewayLambdaRole",
                           assumed_by=iam.ServicePrincipal("apigateway.amazonaws.com"))
    routes = []
    for name, fn, route_key, auth in (
        ("Connect", on_connect, "$connect", "AWS_IAM"),
        ("Disconnect", on_disconnect, "$disconnect", "NONE"),
        ("SendMessage", send_message, "sendmessage", "NONE"),
    ):
        fn.grant_invoke(invoke_role)
        integration = apigatewayv2.CfnIntegration(
            s, f"{name}Integration",
            api_id=ws_api.ref,
            integration_type="AWS_PROXY",
            integration_uri=(f"arn:{s.partition}:apigateway:{s.region}:lambda:path/"
                             f"2015-03-31/functions/{fn.function_arn}/invocations"),
            credentials_arn=invoke_role.role_arn,
        )
        routes.append(apigatewayv2.CfnRoute(s, f"{name}Route", api_id=ws_api.ref,
                                            route_key=route_key, authorization_type=auth,
                                            target=f"integrations/{integration.ref}"))
    # No deployment or stage: the routes are defined, and no endpoint serves them.
    send_message.add_to_role_policy(iam.PolicyStatement(
        actions=["execute-api:ManageConnections"],
        resources=[f"arn:{s.partition}:execute-api:{s.region}:{s.account}:"
                   f"{ws_api.ref}/dev/POST/@connections/*"],
    ))
    exports(
        s,
        WebSocketApiId=(ws_api.ref, "WebSocket API ID"),
        TableName=(table.table_name, "DynamoDB connections table name"),
        OnConnectFunctionName=(on_connect.function_name, "OnConnect Lambda function name"),
        OnDisconnectFunctionName=(on_disconnect.function_name, "OnDisconnect Lambda function name"),
        SendMessageFunctionName=(send_message.function_name, "SendMessage Lambda function name"),
        AuthorizationType=("AWS_IAM", "Authorization type for $connect route"),
    )


def batch_openmp(s: cdk.Stack, prefix: str) -> None:
    repository = ecr.Repository(
        s, "OpenMPRepo",
        repository_name=f"{prefix}-openmp",
        lifecycle_rules=[ecr.LifecycleRule(max_image_count=10,
                                           description="Keep only 10 images")],
        removal_policy=DESTROY,
        empty_on_delete=True,
    )
    vpc = make_vpc(s, "BatchVpc", ("Public", PUBLIC), ("Private", PRIVATE), nat_gateways=1)
    security_group = ec2.SecurityGroup(
        s, "BatchSecurityGroup", vpc=vpc,
        description="Security group for AWS Batch compute environment",
        allow_all_outbound=True)
    service_role = iam.Role(
        s, "BatchServiceRole", assumed_by=iam.ServicePrincipal("batch.amazonaws.com"),
        managed_policies=[iam.ManagedPolicy.from_aws_managed_policy_name(
            "service-role/AWSBatchServiceRole")])
    instance_role = iam.Role(
        s, "BatchEC2InstanceRole", assumed_by=iam.ServicePrincipal("ec2.amazonaws.com"),
        managed_policies=[
            iam.ManagedPolicy.from_aws_managed_policy_name(
                "service-role/AmazonEC2ContainerServiceforEC2Role"),
            iam.ManagedPolicy.from_aws_managed_policy_name("AmazonSSMManagedInstanceCore"),
        ])
    profile = iam.CfnInstanceProfile(s, "BatchInstanceProfile", roles=[instance_role.role_name])
    job_role = iam.Role(
        s, "BatchJobRole", assumed_by=iam.ServicePrincipal("ecs-tasks.amazonaws.com"),
        managed_policies=[iam.ManagedPolicy.from_aws_managed_policy_name(
            "service-role/AmazonECSTaskExecutionRolePolicy")])
    instance_types = ["c6i.large", "c6i.xlarge", "c6i.2xlarge", "c5.large", "c5.xlarge"]
    compute = batch.CfnComputeEnvironment(
        s, "OpenMPComputeEnv",
        type="MANAGED",
        service_role=service_role.role_arn,
        compute_resources=batch.CfnComputeEnvironment.ComputeResourcesProperty(
            type="EC2",
            instance_types=instance_types,
            minv_cpus=0,
            maxv_cpus=256,
            desiredv_cpus=0,
            subnets=[subnet.subnet_id for subnet in vpc.private_subnets],
            security_group_ids=[security_group.security_group_id],
            instance_role=profile.attr_arn,
        ),
    )
    destroy(compute)
    queue = batch.CfnJobQueue(
        s, "OpenMPJobQueue",
        job_queue_name=f"{prefix}-openmp-queue",
        priority=1,
        compute_environment_order=[batch.CfnJobQueue.ComputeEnvironmentOrderProperty(
            compute_environment=compute.ref, order=1)],
    )
    destroy(queue)
    definition = batch.CfnJobDefinition(
        s, "OpenMPJobDefinition",
        type="container",
        job_definition_name=f"{prefix}-openmp-job",
        container_properties=batch.CfnJobDefinition.ContainerPropertiesProperty(
            image=repository.repository_uri, vcpus=2, memory=2048,
            job_role_arn=job_role.role_arn),
    )
    destroy(definition)
    log_group = logs.LogGroup(s, "OpenMPLogGroup",
                              log_group_name=f"/aws/batch/{prefix}-openmp",
                              retention=logs.RetentionDays.ONE_WEEK,
                              removal_policy=DESTROY)
    submit = function(s, "SubmitBatchJobFunction", "batch-submit-job",
                      runtime=lambda_.Runtime.PYTHON_3_11,
                      environment={"JOB_QUEUE": queue.ref, "JOB_DEFINITION": definition.ref},
                      timeout=Duration.seconds(60))
    submit.add_to_role_policy(iam.PolicyStatement(actions=["batch:SubmitJob"],
                                                  resources=[queue.ref, definition.ref]))
    exports(
        s,
        EcrRepositoryUri=(repository.repository_uri, "ECR repository URI for OpenMP images"),
        EcrRepositoryName=(repository.repository_name, "ECR repository name"),
        VpcId=(vpc.vpc_id, "VPC ID for Batch compute environment"),
        ComputeEnvironmentArn=(compute.attr_compute_environment_arn,
                               "Batch compute environment ARN"),
        JobQueueArn=(queue.attr_job_queue_arn, "Batch job queue ARN"),
        JobQueueName=(queue.job_queue_name, "Batch job queue name"),
        JobDefinitionArn=(definition.ref, "Batch job definition ARN"),
        FunctionName=(submit.function_name, "Lambda function name for submitting batch jobs"),
        LogGroupName=(log_group.log_group_name, "CloudWatch log group name"),
        MaxVCpus=("256", "Maximum vCPUs for the compute environment"),
        InstanceTypes=(",".join(instance_types), "Instance types used in the compute environment"),
    )


def app_sync_cars(s: cdk.Stack, prefix: str) -> None:
    cars = dynamodb.Table(s, "CarsTable",
                          partition_key=dynamodb.Attribute(
                              name="licenseplate", type=dynamodb.AttributeType.STRING),
                          table_name=f"{prefix}-cars",
                          removal_policy=DESTROY,
                          billing_mode=dynamodb.BillingMode.PROVISIONED,
                          read_capacity=2, write_capacity=4)
    defects = dynamodb.Table(s, "DefectsTable",
                             partition_key=dynamodb.Attribute(
                                 name="id", type=dynamodb.AttributeType.STRING),
                             removal_policy=DESTROY,
                             table_name=f"{prefix}-defects",
                             billing_mode=dynamodb.BillingMode.PROVISIONED,
                             read_capacity=2, write_capacity=4)
    defects.add_global_secondary_index(
        index_name="defect-by-licenseplate",
        partition_key=dynamodb.Attribute(name="licenseplate",
                                         type=dynamodb.AttributeType.STRING),
        read_capacity=2, write_capacity=4)
    # Private: only an interface endpoint in a VPC reaches it, and none is created.
    api = appsync.GraphqlApi(
        s, "CarAPI",
        name=f"{prefix}-carAPI",
        definition=appsync.Definition.from_file(
            str(_ASSETS / "appsync-schema" / "schema.graphql")),
        authorization_config=appsync.AuthorizationConfig(
            default_authorization=appsync.AuthorizationMode(
                authorization_type=appsync.AuthorizationType.IAM)),
        xray_enabled=True,
        visibility=appsync.Visibility.PRIVATE,
    )
    cars_source = api.add_dynamo_db_data_source("CarsDataSource", cars)
    defects_source = api.add_dynamo_db_data_source("DefectsDataSource", defects)
    cars_fn = appsync.AppsyncFunction(
        s, "CarsFunction", name="getCars", api=api, data_source=cars_source,
        code=appsync.Code.from_asset(str(_ASSETS / "appsync-get-car" / "resolver.js")),
        runtime=appsync.FunctionRuntime.JS_1_0_0)
    defects_fn = appsync.AppsyncFunction(
        s, "DefectsFunction", name="getDefects", api=api, data_source=defects_source,
        code=appsync.Code.from_asset(str(_ASSETS / "appsync-get-defects" / "resolver.js")),
        runtime=appsync.FunctionRuntime.JS_1_0_0)
    pipeline_code = appsync.Code.from_asset(str(_ASSETS / "appsync-pipeline" / "resolver.js"))
    appsync.Resolver(s, "PipelineResolverGetCars", api=api, type_name="Query",
                     field_name="getCar", runtime=appsync.FunctionRuntime.JS_1_0_0,
                     code=pipeline_code, pipeline_config=[cars_fn])
    appsync.Resolver(s, "PipelineResolverGetDefects", api=api, type_name="Car",
                     field_name="defects", runtime=appsync.FunctionRuntime.JS_1_0_0,
                     code=pipeline_code, pipeline_config=[defects_fn])
    exports(
        s,
        GraphqlApiUrl=(api.graphql_url, "AppSync GraphQL API URL"),
        GraphqlApiId=(api.api_id, "AppSync GraphQL API ID"),
        GraphqlApiKey=(api.api_key or "N/A", "AppSync GraphQL API Key"),
        CarsTableName=(cars.table_name, "DynamoDB cars table name"),
        DefectsTableName=(defects.table_name, "DynamoDB defects table name"),
    )


def event_bridge_lambda(s: cdk.Stack, prefix: str) -> None:
    topic = sns.Topic(s, "LambdaSNSTopic", display_name="Lambda SNS Topic",
                      topic_name=f"{prefix}-eventbridge-topic")
    destroy(topic)
    fn = function(s, "EventBridgeLambdaFunction", "eventbridge-sns-publish",
                  runtime=lambda_.Runtime.PYTHON_3_12, handler="index.main",
                  environment={"TOPIC_ARN": topic.topic_arn}, timeout=Duration.seconds(30))
    topic.grant_publish(fn)
    rule = events.Rule(s, "EveryMinuteRule", rule_name=f"{prefix}-every-minute",
                       schedule=events.Schedule.expression("cron(* * ? * * *)"),
                       description="Trigger Lambda function every minute")
    rule.add_target(targets.LambdaFunction(fn))
    exports(
        s,
        TopicArn=(topic.topic_arn, "SNS topic ARN"),
        TopicName=(topic.topic_name, "SNS topic name"),
        FunctionName=(fn.function_name, "Lambda function name"),
        FunctionArn=(fn.function_arn, "Lambda function ARN"),
        RuleName=(rule.rule_name, "EventBridge rule name"),
        RuleArn=(rule.rule_arn, "EventBridge rule ARN"),
        ScheduleExpression=("cron(* * ? * * *)", "EventBridge schedule expression"),
    )


def cloud_front_fns(s: cdk.Stack, prefix: str) -> None:
    bucket = s3.Bucket(s, "WebsiteBucket", bucket_name=f"{prefix}-cf-site",
                       versioned=True, encryption=s3.BucketEncryption.S3_MANAGED,
                       block_public_access=s3.BlockPublicAccess.BLOCK_ALL, enforce_ssl=True,
                       removal_policy=DESTROY, auto_delete_objects=True)
    harden_auto_delete(s, bucket)
    oai = cloudfront.OriginAccessIdentity(s, "OAI", comment=f"OAI for {bucket.bucket_name}")
    bucket.grant_read(oai)
    request_fn = cloudfront.Function(
        s, "RequestFunction",
        function_name=f"{prefix}-request-fn",
        runtime=cloudfront.FunctionRuntime.JS_2_0,
        code=cloudfront.FunctionCode.from_file(
            file_path=str(_ASSETS / "cloudfront-request-function" / "index.js")),
        comment="Adds custom header to viewer requests",
    )
    response_fn = cloudfront.Function(
        s, "ResponseFunction",
        function_name=f"{prefix}-response-fn",
        runtime=cloudfront.FunctionRuntime.JS_2_0,
        code=cloudfront.FunctionCode.from_file(
            file_path=str(_ASSETS / "cloudfront-response-function" / "index.js")),
        comment="Adds custom header to viewer responses",
    )
    # Disabled: the distribution and its functions exist, and no edge location serves it.
    distribution = cloudfront.Distribution(
        s, "Distribution",
        enabled=False,
        default_behavior=cloudfront.BehaviorOptions(
            origin=origins.S3BucketOrigin.with_origin_access_identity(
                bucket, origin_access_identity=oai),
            viewer_protocol_policy=cloudfront.ViewerProtocolPolicy.REDIRECT_TO_HTTPS,
            function_associations=[
                cloudfront.FunctionAssociation(
                    function=request_fn,
                    event_type=cloudfront.FunctionEventType.VIEWER_REQUEST),
                cloudfront.FunctionAssociation(
                    function=response_fn,
                    event_type=cloudfront.FunctionEventType.VIEWER_RESPONSE),
            ],
        ),
        default_root_object="index.html",
    )
    exports(
        s,
        DistributionId=(distribution.distribution_id, "CloudFront distribution ID"),
        DistributionDomainName=(distribution.distribution_domain_name,
                                "CloudFront distribution domain name"),
        BucketName=(bucket.bucket_name, "S3 bucket name for website content"),
        BucketArn=(bucket.bucket_arn, "S3 bucket ARN"),
        RequestFunctionName=(request_fn.function_name, "CloudFront request function name"),
        ResponseFunctionName=(response_fn.function_name, "CloudFront response function name"),
        OaiId=(oai.origin_access_identity_id, "CloudFront Origin Access Identity ID"),
        DefaultRootObject=("index.html", "Default root object for the distribution"),
    )


def backup_s3(s: cdk.Stack, prefix: str) -> None:
    bucket = s3.Bucket(s, "BackupBucket", bucket_name=f"{prefix}-backup-src",
                       versioned=True, encryption=s3.BucketEncryption.S3_MANAGED,
                       block_public_access=s3.BlockPublicAccess.BLOCK_ALL,
                       removal_policy=DESTROY, auto_delete_objects=True)
    # The selection tag's value is this estate's, so the plan selects nothing else.
    Tags.of(bucket).add("daily-backup", prefix)
    harden_auto_delete(s, bucket)
    vault = backup.BackupVault(s, "BackupVault",
                               backup_vault_name=f"{prefix}-s3-backup-vault",
                               removal_policy=DESTROY)
    plan = backup.BackupPlan(
        s, "BackupPlan",
        backup_plan_name=f"{prefix}-s3-daily-backup-plan",
        backup_plan_rules=[backup.BackupPlanRule(
            rule_name="DailyBackupRule", backup_vault=vault,
            delete_after=Duration.days(35),
            schedule_expression=events.Schedule.expression("cron(0 0 * * ? *)"))],
    )
    role = iam.Role(
        s, "BackupRole", assumed_by=iam.ServicePrincipal("backup.amazonaws.com"),
        managed_policies=[
            iam.ManagedPolicy.from_aws_managed_policy_name(
                "AWSBackupServiceRolePolicyForS3Backup"),
            iam.ManagedPolicy.from_aws_managed_policy_name(
                "AWSBackupServiceRolePolicyForS3Restore"),
        ])
    role.add_to_policy(iam.PolicyStatement(
        actions=["kms:Decrypt", "kms:DescribeKey", "kms:GenerateDataKey"], resources=["*"]))
    role.add_to_policy(iam.PolicyStatement(
        actions=["events:DescribeRule", "events:EnableRule", "events:PutRule",
                 "events:DeleteRule", "events:PutTargets", "events:RemoveTargets",
                 "events:ListTargetsByRule", "events:DisableRule"],
        resources=[f"arn:{s.partition}:events:{s.region}:{s.account}:"
                   f"rule/AwsBackupManagedRule*"]))
    plan.add_selection("TagSelection", backup_selection_name=f"{prefix}-s3-selection",
                       role=role,
                       resources=[backup.BackupResource.from_tag("daily-backup", prefix)])
    exports(
        s,
        BucketName=(bucket.bucket_name, "S3 bucket name for backup"),
        BucketArn=(bucket.bucket_arn, "S3 bucket ARN"),
        BackupVaultName=(vault.backup_vault_name, "Backup vault name"),
        BackupVaultArn=(vault.backup_vault_arn, "Backup vault ARN"),
        BackupPlanId=(plan.backup_plan_id, "Backup plan ID"),
        BackupPlanArn=(plan.backup_plan_arn, "Backup plan ARN"),
        RetentionDays=("35", "Backup retention period in days"),
        BackupSelectionTag=(f"daily-backup={prefix}", "Tag used for backup selection"),
    )


_MANAGED_RULE_GROUPS = (
    ("AWSManagedRulesCommonRuleSet", 10),
    ("AWSManagedRulesAmazonIpReputationList", 20),
    ("AWSManagedRulesKnownBadInputsRuleSet", 30),
    ("AWSManagedRulesAnonymousIpList", 40),
    ("AWSManagedRulesLinuxRuleSet", 50),
    ("AWSManagedRulesUnixRuleSet", 60),
)
_SOUTH_AMERICA = ["AR", "BO", "BR", "CL", "CO", "EC", "FK", "GF", "GY", "PY", "PE", "SR", "UY",
                  "VE"]


def _visibility(metric_name: str) -> wafv2.CfnWebACL.VisibilityConfigProperty:
    return wafv2.CfnWebACL.VisibilityConfigProperty(
        sampled_requests_enabled=True, cloud_watch_metrics_enabled=True, metric_name=metric_name)


def waf_regional(s: cdk.Stack, prefix: str) -> None:
    rules = [
        wafv2.CfnWebACL.RuleProperty(
            name=name, priority=priority,
            override_action=wafv2.CfnWebACL.OverrideActionProperty(none={}),
            statement=wafv2.CfnWebACL.StatementProperty(
                managed_rule_group_statement=wafv2.CfnWebACL.ManagedRuleGroupStatementProperty(
                    name=name, vendor_name="AWS")),
            visibility_config=_visibility(name),
        )
        for name, priority in _MANAGED_RULE_GROUPS
    ]
    # Block a request whose source is outside the listed South American countries.
    rules.append(wafv2.CfnWebACL.RuleProperty(
        name="GeoMatch", priority=0,
        action=wafv2.CfnWebACL.RuleActionProperty(block={}),
        statement=wafv2.CfnWebACL.StatementProperty(
            not_statement=wafv2.CfnWebACL.NotStatementProperty(
                statement=wafv2.CfnWebACL.StatementProperty(
                    geo_match_statement=wafv2.CfnWebACL.GeoMatchStatementProperty(
                        country_codes=_SOUTH_AMERICA)))),
        visibility_config=_visibility("GeoMatch"),
    ))
    # At most 100 requests from one address in any five-minute window.
    rules.append(wafv2.CfnWebACL.RuleProperty(
        name="LimitRequests100", priority=1,
        action=wafv2.CfnWebACL.RuleActionProperty(block={}),
        statement=wafv2.CfnWebACL.StatementProperty(
            rate_based_statement=wafv2.CfnWebACL.RateBasedStatementProperty(
                limit=100, aggregate_key_type="IP")),
        visibility_config=_visibility("LimitRequests100"),
    ))
    name = f"{prefix}-waf-regional"
    acl = wafv2.CfnWebACL(
        s, "WafRegional",
        default_action=wafv2.CfnWebACL.DefaultActionProperty(allow={}),
        scope="REGIONAL",
        visibility_config=_visibility("waf-regional"),
        description="WAFv2 ACL for Regional",
        name=name,
        rules=rules,
    )
    Tags.of(acl).add("Name", "waf-Regional", priority=300)
    Tags.of(acl).add("Purpose", "WAF Regional", priority=300)
    Tags.of(acl).add("CreatedBy", "CloudFormation", priority=300)
    exports(
        s,
        WebAclArn=(acl.attr_arn, "WAF Regional arn"),
        WebAclId=(acl.attr_id, "WAF WebACL ID"),
        WebAclName=(name, "WAF WebACL name"),
        WebAclScope=("REGIONAL", "WAF WebACL scope"),
        DefaultAction=("ALLOW", "WAF WebACL default action"),
        ManagedRuleGroups=(",".join(n for n, _ in _MANAGED_RULE_GROUPS), "Managed rule groups"),
        RateLimit=("100", "Rate limit per 5 min per IP"),
    )


def ec2_instance(s: cdk.Stack, prefix: str) -> None:
    # The host sits in a private subnet; its setup reaches package repositories through
    # the NAT, and nothing reaches it from outside the VPC.
    vpc = make_vpc(s, "Ec2InstanceVpc", ("ServerPublic", PUBLIC), ("ServerPrivate", PRIVATE),
                   cidr="10.0.0.0/16", nat_gateways=1)
    ssh_group = ec2.SecurityGroup(s, "Ec2SshSecurityGroup", vpc=vpc,
                                  description="Security Group for SSH",
                                  allow_all_outbound=True)
    ssh_group.add_ingress_rule(ec2.Peer.ipv4("10.0.0.0/16"), ec2.Port.tcp(22),
                               "Allow SSH from VPC CIDR")
    instance_group = ec2.SecurityGroup(s, "Ec2InstanceSG", vpc=vpc,
                                       description="Security group for EC2 instance",
                                       allow_all_outbound=True)
    bucket = s3.Bucket(s, "Ec2AssetsBucket", public_read_access=False,
                       removal_policy=DESTROY,
                       object_ownership=s3.ObjectOwnership.BUCKET_OWNER_PREFERRED,
                       auto_delete_objects=True,
                       block_public_access=s3.BlockPublicAccess.BLOCK_ALL,
                       encryption=s3.BucketEncryption.S3_MANAGED)
    role = iam.Role(
        s, "Ec2InstanceRole",
        assumed_by=iam.ServicePrincipal("ec2.amazonaws.com"),
        inline_policies={"RetentionPolicy": iam.PolicyDocument(statements=[
            iam.PolicyStatement(resources=["*"], actions=["logs:PutRetentionPolicy"])])},
        managed_policies=[
            iam.ManagedPolicy.from_aws_managed_policy_name("AmazonSSMManagedInstanceCore"),
            iam.ManagedPolicy.from_aws_managed_policy_name("CloudWatchAgentServerPolicy"),
        ],
    )
    bucket.grant_read_write(role)
    user_data = ec2.UserData.for_linux()
    user_data.add_commands(
        "dnf update -y",
        "dnf install -y amazon-cloudwatch-agent nodejs20 python3-pip zip unzip docker",
        "sudo systemctl enable docker",
        "sudo systemctl start docker",
        "mkdir -p /home/ec2-user/sample",
        f"aws s3 cp s3://{bucket.bucket_name}/sample /home/ec2-user/sample --recursive",
    )
    agent_log_group = f"/ec2/log/{prefix}/"
    agent_config = json.dumps({
        "agent": {"run_as_user": "root"},
        "logs": {"logs_collected": {"files": {"collect_list": [
            {"file_path": "/var/log/cloud-init-output.log",
             "log_group_name": agent_log_group,
             "log_stream_name": "{instance_id}-cloud-init-output", "retention_in_days": 7},
            {"file_path": "/var/log/cloud-init.log", "log_group_name": agent_log_group,
             "log_stream_name": "{instance_id}-cloud-init", "retention_in_days": 7},
        ]}}},
    }, indent=2)
    config_sh = ("#!/bin/bash -xe\n/opt/aws/amazon-cloudwatch-agent/bin/"
                 "amazon-cloudwatch-agent-ctl -a fetch-config -m ec2 -s -c "
                 "file:/tmp/amazon-cloudwatch-agent.json\n")
    ssh_pub_key = "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQDplaceholder ec2-user"
    instance = ec2.Instance(
        s, "Ec2InstanceHost",
        vpc=vpc,
        vpc_subnets=ec2.SubnetSelection(subnet_type=PRIVATE),
        instance_type=ec2.InstanceType.of(ec2.InstanceClass.T3, ec2.InstanceSize.SMALL),
        machine_image=ec2.MachineImage.latest_amazon_linux2023(),
        user_data=user_data,
        security_group=instance_group,
        require_imdsv2=True,
        init=ec2.CloudFormationInit.from_config_sets(
            config_sets={"default": ["config"]},
            configs={"config": ec2.InitConfig([
                ec2.InitFile.from_object("/etc/config.json",
                                         {"STACK_ID": s.artifact_id}),
                ec2.InitFile.from_string("/tmp/amazon-cloudwatch-agent.json", agent_config),
                ec2.InitFile.from_string("/etc/config.sh", config_sh),
                ec2.InitFile.from_string("/home/ec2-user/.ssh/authorized_keys",
                                         ssh_pub_key + "\n"),
                ec2.InitCommand.shell_command("chmod +x /etc/config.sh"),
                ec2.InitCommand.shell_command("/etc/config.sh"),
            ])},
        ),
        init_options=ec2.ApplyCloudFormationInitOptions(
            timeout=Duration.minutes(10), include_url=True, include_role=True,
            print_log=True),
        role=role,
    )
    destroy(instance)
    instance.add_security_group(ssh_group)
    exports(
        s,
        InstanceId=(instance.instance_id, "EC2 instance ID"),
        InstanceType=("t3.small", "EC2 instance type"),
        VpcId=(vpc.vpc_id, "VPC ID"),
        VpcCidr=("10.0.0.0/16", "VPC CIDR block"),
        SecurityGroupId=(instance_group.security_group_id, "Security group ID"),
        BucketName=(bucket.bucket_name, "S3 bucket name for assets"),
        RoleName=(role.role_name, "IAM role name for EC2 instance"),
        AgentLogGroupName=(agent_log_group, "Log group the CloudWatch agent writes to"),
        SsmSessionCommand=(f"aws ssm start-session --target {instance.instance_id}",
                           "AWS CLI command to start SSM session"),
        SshCommand=(f"ssh ec2-user@{instance.instance_private_dns_name}",
                    "SSH command to connect to the EC2 instance from inside the VPC"),
    )


def ec2_connect(s: cdk.Stack, prefix: str) -> None:
    vpc = make_vpc(s, "InstanceConnectVpc", ("PrivateIsolated", ISOLATED), cidr="10.0.0.0/16")
    group = ec2.SecurityGroup(
        s, "InstanceConnectSG", vpc=vpc,
        description="Security group for EC2 Instance Connect - VPC traffic only",
        allow_all_outbound=True)
    group.add_ingress_rule(ec2.Peer.ipv4("10.0.0.0/16"), ec2.Port.all_traffic(),
                           "Allow all traffic from VPC CIDR")
    role = iam.Role(s, "InstanceConnectRole",
                    assumed_by=iam.ServicePrincipal("ec2.amazonaws.com"),
                    managed_policies=[iam.ManagedPolicy.from_aws_managed_policy_name(
                        "AmazonSSMManagedInstanceCore")])
    instance = ec2.Instance(
        s, "InstanceConnectHost",
        vpc=vpc, role=role, security_group=group,
        instance_type=ec2.InstanceType.of(ec2.InstanceClass.T3, ec2.InstanceSize.MICRO),
        machine_image=ec2.MachineImage.latest_amazon_linux2023(),
        vpc_subnets=ec2.SubnetSelection(subnet_type=ISOLATED),
        require_imdsv2=True,
    )
    destroy(instance)
    endpoint = ec2.CfnInstanceConnectEndpoint(
        s, "InstanceConnectEndpoint",
        subnet_id=vpc.select_subnets(
            subnet_type=ISOLATED).subnet_ids[0],
        security_group_ids=[group.security_group_id],
        preserve_client_ip=False,
    )
    exports(
        s,
        InstanceId=(instance.instance_id, "EC2 instance ID"),
        VpcId=(vpc.vpc_id, "VPC ID"),
        SubnetType=("PRIVATE_ISOLATED", "Subnet type used for the instance"),
        SecurityGroupId=(group.security_group_id, "Security group ID"),
        InstanceConnectEndpointId=(endpoint.attr_id, "Instance Connect Endpoint ID"),
        InstanceType=("t3.micro", "EC2 instance type"),
    )


def _component_yaml(name: str, commands: list[str]) -> str:
    lines = [f"name: {name}", "schemaVersion: 1.0", "phases:", "  - name: build", "    steps:",
             f"      - name: {name}", "        action: ExecuteBash", "        inputs:",
             "          commands:"]
    return "\n".join(lines + [f"            - {c}" for c in commands])


def image_builder(s: cdk.Stack, prefix: str) -> None:
    repository = ecr.Repository(
        s, "ImageBuilderRepo",
        lifecycle_rules=[ecr.LifecycleRule(max_image_count=10,
                                           description="Keep only 10 images")],
        removal_policy=DESTROY, empty_on_delete=True)
    role = iam.Role(s, "ImageBuilderRole",
                    assumed_by=iam.ServicePrincipal("ec2.amazonaws.com"),
                    managed_policies=[
                        iam.ManagedPolicy.from_aws_managed_policy_name(n) for n in (
                            "AmazonSSMManagedInstanceCore",
                            "EC2InstanceProfileForImageBuilder",
                            "EC2InstanceProfileForImageBuilderECRContainerBuilds")])
    profile = iam.CfnInstanceProfile(s, "ImageBuilderInstanceProfile", roles=[role.role_name])
    components = [
        imagebuilder.CfnComponent(
            s, construct, name=f"{prefix}-{name}", platform="Linux", version="1.0.0",
            data=_component_yaml(name, commands))
        for construct, name, commands in (
            ("InstallGitComponent", "InstallGit", ["yum install -y git"]),
            ("InstallNodejsComponent", "InstallNodejs", ["dnf install -y nodejs20"]),
            ("InstallDockerComponent", "InstallDocker",
             ["yum install -y docker", "systemctl enable docker", "systemctl start docker"]),
        )
    ]
    target = imagebuilder.CfnContainerRecipe.TargetContainerRepositoryProperty(
        repository_name=repository.repository_name, service="ECR")
    recipe = imagebuilder.CfnContainerRecipe(
        s, "ContainerRecipe",
        name=f"{prefix}-recipe",
        container_type="DOCKER",
        version="2.1.2",
        parent_image=(f"arn:{s.partition}:imagebuilder:{s.region}:aws:image/"
                      f"amazon-linux-2023-x86-latest/x.x.x"),
        components=[imagebuilder.CfnContainerRecipe.ComponentConfigurationProperty(
            component_arn=c.attr_arn) for c in components],
        target_repository=target,
        dockerfile_template_data="\n".join([
            "FROM {{{ imagebuilder:parentImage }}}",
            "{{{ imagebuilder:environments }}}",
            "{{{ imagebuilder:components }}}",
        ]),
    )
    infra = imagebuilder.CfnInfrastructureConfiguration(
        s, "InfraConfig", name=f"{prefix}-infra", instance_profile_name=profile.ref,
        instance_types=["t3.medium"], terminate_instance_on_failure=True)
    infra.add_dependency(profile)
    distribution = imagebuilder.CfnDistributionConfiguration(
        s, "DistributionConfig",
        name=f"{prefix}-dist",
        distributions=[imagebuilder.CfnDistributionConfiguration.DistributionProperty(
            region=s.region,
            container_distribution_configuration={"TargetRepository": {
                "RepositoryName": repository.repository_name, "Service": "ECR"}},
        )],
    )
    pipeline = imagebuilder.CfnImagePipeline(
        s, "ImagePipeline",
        name=f"{prefix}-image-pipeline",
        container_recipe_arn=recipe.attr_arn,
        infrastructure_configuration_arn=infra.attr_arn,
        distribution_configuration_arn=distribution.attr_arn,
        status="ENABLED",
        image_tests_configuration=imagebuilder.CfnImagePipeline.ImageTestsConfigurationProperty(
            image_tests_enabled=False),
    )
    exports(
        s,
        EcrRepositoryUri=(repository.repository_uri, "ECR repository URI"),
        EcrRepositoryName=(repository.repository_name, "ECR repository name"),
        PipelineArn=(pipeline.attr_arn, "Image Builder pipeline ARN"),
        InfrastructureConfigArn=(infra.attr_arn, "Infrastructure configuration ARN"),
        DistributionConfigArn=(distribution.attr_arn, "Distribution configuration ARN"),
        RecipeArn=(recipe.attr_arn, "Container recipe ARN"),
        InstanceProfileName=(profile.ref, "Instance profile name"),
        ComponentNames=("InstallGit,InstallNodejs,InstallDocker",
                        "Names of Image Builder components"),
    )


def code_pipeline_deploy(s: cdk.Stack, prefix: str) -> None:
    code_repo = codecommit.Repository(s, "CodeRepo",
                                      repository_name=f"{prefix}-simple-code-repo",
                                      description="Source code repository for pipeline")
    destroy(code_repo)
    image_repo = ecr.Repository(s, "AppEcrRepo", repository_name=f"{prefix}-pipeline-app",
                                removal_policy=DESTROY, empty_on_delete=True)
    task_definition = ecs.FargateTaskDefinition(s, "TaskDef", cpu=256, memory_limit_mib=512)
    # Nginx serves until a pipeline run pushes the built image and swaps task definitions.
    task_definition.add_container(
        "web", container_name="web",
        image=ecs.ContainerImage.from_registry("public.ecr.aws/nginx/nginx:stable"),
        port_mappings=[ecs.PortMapping(container_port=80)],
        logging=ecs.LogDrivers.aws_logs(stream_prefix="web"))
    build_project = codebuild.Project(
        s, "BuildProject",
        project_name=f"{prefix}-pipeline-build",
        build_spec=codebuild.BuildSpec.from_object({
            "version": "0.2",
            "phases": {
                "pre_build": {"commands": [
                    "cd app",
                    "echo Logging in to Amazon ECR...",
                    "aws --version",
                    "aws ecr get-login-password --region $REGION | docker login --username "
                    "AWS --password-stdin $AWS_ACCOUNT_ID.dkr.ecr.$REGION.amazonaws.com",
                ]},
                "build": {"commands": [
                    "echo Building the Docker image...",
                    "docker build -t $IMAGE_REPO_NAME:$IMAGE_TAG .",
                    "docker tag $IMAGE_REPO_NAME:$IMAGE_TAG $AWS_ACCOUNT_ID.dkr.ecr.$REGION."
                    "amazonaws.com/$IMAGE_REPO_NAME:$IMAGE_TAG",
                ]},
                "post_build": {"commands": [
                    "echo Pushing the Docker image...",
                    "docker push $AWS_ACCOUNT_ID.dkr.ecr.$REGION.amazonaws.com/"
                    "$IMAGE_REPO_NAME:$IMAGE_TAG",
                    "echo Container image to be used $REPOSITORY_URI:$IMAGE_TAG",
                    'sed -i "s|REPOSITORY_URI|${REPOSITORY_URI}|g" taskdef.json',
                    'sed -i "s|IMAGE_TAG|${IMAGE_TAG}|g" taskdef.json',
                    'sed -i "s|TASK_ROLE_ARN|${TASK_ROLE_ARN}|g" taskdef.json',
                    'sed -i "s|EXECUTION_ROLE_ARN|${EXECUTION_ROLE_ARN}|g" taskdef.json',
                    'sed -i "s|TASK_DEFINITION_ARN|${TASK_DEFINITION_ARN}|g" appspec.yaml',
                    "cat appspec.yaml && cat taskdef.json",
                    "cp appspec.yaml ../",
                    "cp taskdef.json ../",
                ]},
            },
            "artifacts": {"files": ["appspec.yaml", "taskdef.json"]},
        }),
        source=codebuild.Source.code_commit(repository=code_repo),
        environment=codebuild.BuildEnvironment(
            privileged=True,
            environment_variables={
                name: codebuild.BuildEnvironmentVariable(value=value)
                for name, value in (
                    ("AWS_ACCOUNT_ID", s.account),
                    ("REGION", s.region),
                    ("IMAGE_TAG", "latest"),
                    ("IMAGE_REPO_NAME", image_repo.repository_name),
                    ("REPOSITORY_URI", image_repo.repository_uri),
                    ("TASK_DEFINITION_ARN", task_definition.task_definition_arn),
                    ("TASK_ROLE_ARN", task_definition.task_role.role_arn),
                    ("EXECUTION_ROLE_ARN", task_definition.execution_role.role_arn),
                )
            },
        ),
    )
    test_project = codebuild.Project(
        s, "TestProject",
        project_name=f"{prefix}-pipeline-test",
        build_spec=codebuild.BuildSpec.from_object({
            "version": "0.2",
            "phases": {
                "pre_build": {"commands": ["npm install"]},
                "build": {"commands": ["npm run test", "npm run build"]},
            },
            "reports": {"jest_reports": {"files": ["report.xml"], "file-format": "JUNITXML",
                                         "base-directory": "./"}},
        }),
        source=codebuild.Source.code_commit(repository=code_repo),
        environment=codebuild.BuildEnvironment(
            build_image=codebuild.LinuxBuildImage.STANDARD_7_0),
    )
    image_repo.grant_pull_push(build_project)
    trigger_fn = function(s, "TriggerBuildFunction", "codepipeline-trigger-build",
                          architecture=lambda_.Architecture.ARM_64,
                          environment={"REGION": s.region,
                                       "CODEBUILD_PROJECT_NAME": build_project.project_name},
                          timeout=Duration.seconds(60),
                          initial_policy=[iam.PolicyStatement(
                              effect=iam.Effect.ALLOW, actions=["codebuild:StartBuild"],
                              resources=[build_project.project_arn])])
    invoke = cr.AwsSdkCall(
        service="Lambda", action="invoke",
        parameters={"FunctionName": trigger_fn.function_name, "InvocationType": "Event"},
        physical_resource_id=cr.PhysicalResourceId.of("id"))
    trigger = cr.AwsCustomResource(
        s, "BuildLambdaTrigger",
        # The bundled SDK makes the call; no package is fetched at deploy time.
        install_latest_aws_sdk=False,
        policy=cr.AwsCustomResourcePolicy.from_statements([iam.PolicyStatement(
            effect=iam.Effect.ALLOW, actions=["lambda:InvokeFunction"],
            resources=[trigger_fn.function_arn])]),
        on_create=invoke,
        on_update=cr.AwsSdkCall(
            service="Lambda", action="invoke",
            parameters={"FunctionName": trigger_fn.function_name,
                        "InvocationType": "Event"}),
    )
    vpc = make_vpc(s, "PipelineVpc", ("Public", PUBLIC), ("Private", PRIVATE), cidr="10.50.0.0/16",
                   nat_gateways=1)
    vpc.node.add_dependency(trigger)
    alb_group = ec2.SecurityGroup(s, "AlbSecurityGroup", vpc=vpc,
                                  description="Security group for internal ALB",
                                  allow_all_outbound=True)
    alb_group.add_ingress_rule(ec2.Peer.ipv4("10.50.0.0/16"), ec2.Port.tcp(80),
                               "Allow HTTP from VPC CIDR only")
    alb = elbv2.ApplicationLoadBalancer(s, "Alb", vpc=vpc, internet_facing=False,
                                        security_group=alb_group)

    def target_group(construct: str) -> elbv2.ApplicationTargetGroup:
        return elbv2.ApplicationTargetGroup(
            s, construct, vpc=vpc, port=80, protocol=elbv2.ApplicationProtocol.HTTP,
            target_type=elbv2.TargetType.IP,
            health_check=elbv2.HealthCheck(path="/", interval=Duration.seconds(30)))

    blue = target_group("BlueTargetGroup")
    green = target_group("GreenTargetGroup")
    # open=False: the security group admits only the VPC CIDR, never any address.
    prod_listener = alb.add_listener("ProdListener", port=80, default_target_groups=[blue],
                                     open=False)
    test_listener = alb.add_listener("TestListener", port=8080,
                                     default_target_groups=[green], open=False)
    alb_group.add_ingress_rule(ec2.Peer.ipv4("10.50.0.0/16"), ec2.Port.tcp(8080),
                               "Allow test listener from VPC CIDR only")
    cluster = ecs.Cluster(s, "EcsCluster", vpc=vpc,
                          cluster_name=f"{prefix}-pipeline-cluster",
                          enable_fargate_capacity_providers=True)
    service = ecs.FargateService(
        s, "FargateService",
        cluster=cluster,
        task_definition=task_definition,
        desired_count=1,
        service_name="fargate-frontend-service",
        deployment_controller=ecs.DeploymentController(
            type=ecs.DeploymentControllerType.CODE_DEPLOY),
    )
    service.attach_to_application_target_group(blue)
    source_output = codepipeline.Artifact("SourceOutput")
    build_output = codepipeline.Artifact("BuildOutput")
    application = codedeploy.EcsApplication(s, "EcsCodeDeployApp",
                                            application_name=f"{prefix}-pipeline-ecs-app")
    deployment_group = codedeploy.EcsDeploymentGroup(
        s, "EcsDeploymentGroup",
        application=application,
        deployment_group_name=f"{prefix}-pipeline-ecs-dg",
        service=service,
        blue_green_deployment_config=codedeploy.EcsBlueGreenDeploymentConfig(
            blue_target_group=blue, green_target_group=green, listener=prod_listener,
            test_listener=test_listener),
        deployment_config=codedeploy.EcsDeploymentConfig.ALL_AT_ONCE,
    )
    pipeline = codepipeline.Pipeline(
        s, "Pipeline",
        pipeline_name=f"{prefix}-build-deploy",
        pipeline_type=codepipeline.PipelineType.V2,
        stages=[
            codepipeline.StageProps(stage_name="Source", actions=[
                cpactions.CodeCommitSourceAction(action_name="CodeCommit_Source",
                                                 repository=code_repo, output=source_output,
                                                 branch="main")]),
            codepipeline.StageProps(stage_name="Test", actions=[
                cpactions.CodeBuildAction(action_name="Run_Tests", project=test_project,
                                          input=source_output)]),
            codepipeline.StageProps(stage_name="Build", actions=[
                cpactions.CodeBuildAction(action_name="Docker_Build", project=build_project,
                                          input=source_output, outputs=[build_output])]),
            codepipeline.StageProps(stage_name="Deploy", actions=[
                cpactions.CodeDeployEcsDeployAction(
                    action_name="ECS_BlueGreen_Deploy", deployment_group=deployment_group,
                    app_spec_template_input=build_output,
                    task_definition_template_input=build_output)]),
        ],
    )
    destroy(pipeline)
    exports(
        s,
        VpcId=(vpc.vpc_id, "VPC ID for the pipeline infrastructure"),
        EcrRepositoryUri=(image_repo.repository_uri, "ECR repository URI"),
        EcsClusterName=(cluster.cluster_name, "ECS cluster name"),
        EcsClusterArn=(cluster.cluster_arn, "ECS cluster ARN"),
        EcsServiceName=(service.service_name, "ECS Fargate service name"),
        AlbDnsName=(alb.load_balancer_dns_name, "Internal ALB DNS name"),
        AlbArn=(alb.load_balancer_arn, "ALB ARN"),
        BlueTargetGroupArn=(blue.target_group_arn, "Blue target group ARN"),
        CodeCommitRepoName=(code_repo.repository_name, "CodeCommit repository name"),
        CodeCommitRepoArn=(code_repo.repository_arn, "CodeCommit repository ARN"),
        PipelineName=(pipeline.pipeline_name, "CodePipeline name"),
        PipelineArn=(pipeline.pipeline_arn, "CodePipeline ARN"),
        BuildProjectName=(build_project.project_name, "CodeBuild Docker build project name"),
        TestProjectName=(test_project.project_name, "CodeBuild test project name"),
        DeploymentGroupName=(deployment_group.deployment_group_name,
                             "CodeDeploy deployment group name"),
        FunctionName=(trigger_fn.function_name, "Lambda trigger function name"),
    )


def transfer_sftp(s: cdk.Stack, prefix: str) -> None:
    vpc = make_vpc(s, "SftpVpc", ("Public", PUBLIC))
    group = ec2.SecurityGroup(s, "SftpSecurityGroup", vpc=vpc,
                              description="Security group for SFTP Transfer server",
                              allow_all_outbound=True)
    group.add_ingress_rule(ec2.Peer.ipv4("10.0.0.0/8"), ec2.Port.tcp(22),
                           "Allow SFTP access from internal network only")
    bucket = s3.Bucket(s, "SftpDataBucket", bucket_name=f"{prefix}-sftp-data",
                       encryption=s3.BucketEncryption.S3_MANAGED, versioned=True,
                       block_public_access=s3.BlockPublicAccess.BLOCK_ALL,
                       removal_policy=DESTROY, auto_delete_objects=True)
    harden_auto_delete(s, bucket)
    logging_role = iam.Role(s, "TransferLoggingRole",
                            assumed_by=iam.ServicePrincipal("transfer.amazonaws.com"),
                            description="IAM role for Transfer Family CloudWatch logging")
    logging_role.add_to_policy(iam.PolicyStatement(
        actions=["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents",
                 "logs:DescribeLogStreams"],
        resources=[f"arn:{s.partition}:logs:{s.region}:{s.account}:"
                   f"log-group:/aws/transfer/*"]))
    user_role = iam.Role(s, "SftpUserRole",
                         assumed_by=iam.ServicePrincipal("transfer.amazonaws.com"),
                         description="IAM role for SFTP user S3 access")
    bucket.grant_read_write(user_role)
    log_group = logs.LogGroup(s, "SftpLogGroup", log_group_name=f"/aws/transfer/{prefix}",
                              retention=logs.RetentionDays.ONE_MONTH,
                              removal_policy=DESTROY)
    # A VPC endpoint without Elastic IPs: reachable only at its private addresses.
    server = transfer.CfnServer(
        s, "SftpServer",
        endpoint_type="VPC",
        protocols=["SFTP"],
        identity_provider_type="SERVICE_MANAGED",
        logging_role=logging_role.role_arn,
        endpoint_details=transfer.CfnServer.EndpointDetailsProperty(
            vpc_id=vpc.vpc_id,
            subnet_ids=[subnet.subnet_id for subnet in vpc.public_subnets],
            security_group_ids=[group.security_group_id],
        ),
    )
    destroy(server)
    user = transfer.CfnUser(
        s, "SftpUser",
        server_id=server.attr_server_id,
        user_name="sftp-user",
        role=user_role.role_arn,
        home_directory_type="LOGICAL",
        home_directory_mappings=[transfer.CfnUser.HomeDirectoryMapEntryProperty(
            entry="/", target=f"/{bucket.bucket_name}/sftp-user")],
    )
    destroy(user)
    metric_filter = logs.MetricFilter(
        s, "SftpErrorMetricFilter", log_group=log_group,
        filter_pattern=logs.FilterPattern.literal("ERROR"),
        metric_namespace="SFTP/Transfer", metric_name="SftpErrors", metric_value="1",
        default_value=0)
    alarm = cloudwatch.Alarm(
        s, "SftpErrorAlarm",
        alarm_name=f"{prefix}-sftp-error-alarm",
        alarm_description="Alarm when SFTP transfer errors exceed threshold",
        metric=metric_filter.metric(statistic="Sum", period=Duration.minutes(5)),
        threshold=1,
        evaluation_periods=5,
        comparison_operator=cloudwatch.ComparisonOperator.GREATER_THAN_OR_EQUAL_TO_THRESHOLD,
        treat_missing_data=cloudwatch.TreatMissingData.NOT_BREACHING,
    )
    exports(
        s,
        ServerEndpoint=(f"{server.attr_server_id}.server.transfer.{s.region}.amazonaws.com",
                        "SFTP server endpoint"),
        ServerId=(server.attr_server_id, "Transfer Family server ID"),
        ServerArn=(server.attr_arn, "Transfer Family server ARN"),
        BucketName=(bucket.bucket_name, "S3 bucket name for SFTP data"),
        BucketArn=(bucket.bucket_arn, "S3 bucket ARN for SFTP data"),
        UserName=(user.user_name, "SFTP user name"),
        VpcId=(vpc.vpc_id, "VPC ID for SFTP server"),
        SecurityGroupId=(group.security_group_id, "Security group ID for SFTP server"),
        LogGroupName=(log_group.log_group_name, "CloudWatch log group name"),
        AlarmName=(alarm.alarm_name, "CloudWatch alarm name for SFTP errors"),
        Protocol=("SFTP", "Transfer protocol"),
        EndpointType=("VPC", "Server endpoint type"),
        AllowedIps=("10.0.0.0/8", "Allowed IP range for SFTP access"),
    )


def r53_resolver(s: cdk.Stack, prefix: str) -> None:
    cidr = "10.24.34.0/23"
    vpc = make_vpc(s, "ResolverVpc", ("Isolated", ISOLATED), cidr=cidr)
    group = ec2.SecurityGroup(s, "ResolverSecurityGroup", vpc=vpc,
                              description="Security group for Route 53 Resolver endpoints",
                              allow_all_outbound=True)
    group.add_ingress_rule(ec2.Peer.ipv4(cidr), ec2.Port.tcp(53), "Allow DNS TCP from VPC CIDR")
    group.add_ingress_rule(ec2.Peer.ipv4(cidr), ec2.Port.udp(53), "Allow DNS UDP from VPC CIDR")
    domains = route53resolver.CfnFirewallDomainList(
        s, "BlockedDomainList", name=f"{prefix}-resolver-blocked",
        domains=["example.com", "example.net"])
    destroy(domains)
    rule_group = route53resolver.CfnFirewallRuleGroup(
        s, "FirewallRuleGroup", name=f"{prefix}-resolver-rules",
        firewall_rules=[route53resolver.CfnFirewallRuleGroup.FirewallRuleProperty(
            action="BLOCK", block_response="NODATA",
            firewall_domain_list_id=domains.attr_id, priority=10)])
    destroy(rule_group)
    association = route53resolver.CfnFirewallRuleGroupAssociation(
        s, "FirewallRuleGroupAssociation", name=f"{prefix}-resolver-assoc",
        firewall_rule_group_id=rule_group.attr_id, vpc_id=vpc.vpc_id, priority=101)
    destroy(association)
    addresses = [route53resolver.CfnResolverEndpoint.IpAddressRequestProperty(
        subnet_id=subnet.subnet_id) for subnet in vpc.isolated_subnets]
    outbound = route53resolver.CfnResolverEndpoint(
        s, "OutboundResolverEndpoint", name=f"{prefix}-outbound-resolver",
        direction="OUTBOUND", security_group_ids=[group.security_group_id],
        ip_addresses=addresses)
    destroy(outbound)
    inbound = route53resolver.CfnResolverEndpoint(
        s, "InboundResolverEndpoint", name=f"{prefix}-inbound-resolver",
        direction="INBOUND", security_group_ids=[group.security_group_id],
        ip_addresses=addresses)
    destroy(inbound)
    exports(
        s,
        VpcId=(vpc.vpc_id, "VPC ID for resolver infrastructure"),
        VpcCidr=(cidr, "VPC CIDR block"),
        InboundEndpointId=(inbound.attr_resolver_endpoint_id, "Inbound resolver endpoint ID"),
        OutboundEndpointId=(outbound.attr_resolver_endpoint_id, "Outbound resolver endpoint ID"),
        SecurityGroupId=(group.security_group_id, "Security group ID for resolver endpoints"),
        FirewallDomainListId=(domains.attr_id, "DNS Firewall domain list ID"),
        FirewallRuleGroupId=(rule_group.attr_id, "DNS Firewall rule group ID"),
        FirewallRuleGroupAssociationId=(association.attr_id,
                                        "DNS Firewall rule group association ID"),
        BlockedDomains=("example.com,example.net", "Blocked domain names"),
    )


def rabbit_mq(s: cdk.Stack, prefix: str) -> None:
    vpc = make_vpc(s, "RabbitMqVpc", ("Isolated", ISOLATED))
    vpc.add_interface_endpoint(
        "SecretsManagerEndpoint", service=ec2.InterfaceVpcEndpointAwsService.SECRETS_MANAGER)
    group = ec2.SecurityGroup(s, "BrokerSecurityGroup", vpc=vpc,
                              description="Security group for RabbitMQ broker",
                              allow_all_outbound=True)
    group.add_ingress_rule(ec2.Peer.ipv4(vpc.vpc_cidr_block), ec2.Port.tcp(5671),
                           "Allow AMQPS from VPC CIDR")
    secret = secretsmanager.Secret(
        s, "BrokerSecret",
        secret_name=f"{prefix}-rabbitmq-credentials",
        description="Credentials for RabbitMQ broker",
        generate_secret_string=secretsmanager.SecretStringGenerator(
            secret_string_template=json.dumps({"username": "admin"}),
            generate_string_key="password", exclude_punctuation=True, password_length=24),
    )
    destroy(secret)
    broker_name = f"{prefix}-rabbitmq"
    broker = amazonmq.CfnBroker(
        s, "RabbitMqBroker",
        broker_name=broker_name,
        engine_type="RABBITMQ",
        engine_version="3.13",
        host_instance_type="mq.m5.large",
        deployment_mode="SINGLE_INSTANCE",
        publicly_accessible=False,
        auto_minor_version_upgrade=True,
        subnet_ids=[vpc.isolated_subnets[0].subnet_id],
        security_groups=[group.security_group_id],
        users=[amazonmq.CfnBroker.UserProperty(
            username="admin",
            password=secret.secret_value_from_json("password").unsafe_unwrap())],
        logs=amazonmq.CfnBroker.LogListProperty(general=True),
    )
    destroy(broker)
    logs.LogGroup(s, "RabbitMqLogGroup", log_group_name=f"/aws/amazonmq/{prefix}",
                  retention=logs.RetentionDays.ONE_WEEK, removal_policy=DESTROY)
    consumer = function(s, "RabbitMqConsumer", "mq-rabbitmq-consumer",
                        function_name=f"{prefix}-rabbitmq-consumer", timeout=Duration.seconds(60),
                        vpc=vpc, vpc_subnets=ec2.SubnetSelection(subnet_type=ISOLATED))
    secret.grant_read(consumer)
    consumer.add_to_role_policy(iam.PolicyStatement(
        actions=["mq:DescribeBroker", "ec2:CreateNetworkInterface",
                 "ec2:DescribeNetworkInterfaces", "ec2:DescribeVpcs",
                 "ec2:DeleteNetworkInterface", "ec2:DescribeSubnets",
                 "ec2:DescribeSecurityGroups"],
        resources=["*"]))
    mapping = lambda_.CfnEventSourceMapping(
        s, "RabbitMQEventSource",
        function_name=consumer.function_name,
        event_source_arn=broker.attr_arn,
        queues=["testQueue"],
        source_access_configurations=[
            lambda_.CfnEventSourceMapping.SourceAccessConfigurationProperty(
                type="BASIC_AUTH", uri=secret.secret_arn),
            lambda_.CfnEventSourceMapping.SourceAccessConfigurationProperty(
                type="VIRTUAL_HOST", uri="/"),
        ],
        batch_size=1,
    )
    mapping.add_dependency(broker)
    exports(
        s,
        BrokerArn=(broker.attr_arn, "RabbitMQ broker ARN"),
        BrokerId=(broker.ref, "RabbitMQ broker ID"),
        BrokerName=(broker_name, "RabbitMQ broker name"),
        SecretArn=(secret.secret_arn, "Secrets Manager secret ARN for broker credentials"),
        FunctionName=(consumer.function_name, "Lambda consumer function name"),
        FunctionArn=(consumer.function_arn, "Lambda consumer function ARN"),
        VpcId=(vpc.vpc_id, "VPC ID for RabbitMQ infrastructure"),
        SecurityGroupId=(group.security_group_id, "Security group ID for RabbitMQ broker"),
        QueueName=("testQueue", "RabbitMQ queue name"),
        EngineType=("RABBITMQ", "Broker engine type"),
        EngineVersion=("3.13", "Broker engine version"),
        HostInstanceType=("mq.m5.large", "Broker host instance type"),
    )


def ddb_stream_sns(s: cdk.Stack, prefix: str) -> None:
    topic = sns.Topic(s, "DdbStreamTopic", topic_name=f"{prefix}-ddb-stream-topic",
                      display_name="SNS Topic for DDB Stream Inventory Alerts",
                      enforce_ssl=True)
    # Encrypted with the AWS managed SNS key.
    topic.node.default_child.add_property_override("KmsMasterKeyId", "alias/aws/sns")
    destroy(topic)
    # A key of the stack's own, so the tables never wait on the account's managed key.
    table_key = kms.Key(s, "DdbStreamTableKey", removal_policy=DESTROY, enable_key_rotation=True)

    def stream_table(construct: str, name: str, pitr: bool) -> dynamodb.Table:
        return dynamodb.Table(
            s, construct, table_name=f"{prefix}-{name}",
            partition_key=dynamodb.Attribute(name="id", type=dynamodb.AttributeType.STRING),
            stream=dynamodb.StreamViewType.NEW_AND_OLD_IMAGES,
            billing_mode=dynamodb.BillingMode.PAY_PER_REQUEST,
            encryption=dynamodb.TableEncryption.CUSTOMER_MANAGED, encryption_key=table_key,
            point_in_time_recovery_specification=(
                dynamodb.PointInTimeRecoverySpecification(
                    point_in_time_recovery_enabled=True) if pitr else None),
            removal_policy=DESTROY)

    def stream_fn(construct: str, name: str, env: dict) -> lambda_.Function:
        return function(s, construct, "dynamodb-stream-handler", function_name=f"{prefix}-{name}",
                        tracing=lambda_.Tracing.ACTIVE,
                        environment={"SNS_TOPIC_ARN": topic.topic_arn, **env})

    def stream_source(table: dynamodb.Table, dlq: sqs.Queue) -> event_sources.DynamoEventSource:
        return event_sources.DynamoEventSource(
            table, starting_position=lambda_.StartingPosition.TRIM_HORIZON,
            on_failure=event_sources.SqsDlq(dlq), bisect_batch_on_error=True,
            max_record_age=Duration.hours(24), retry_attempts=500)

    dlq_l2 = sqs.Queue(s, "DdbStreamL2Dlq", queue_name=f"{prefix}-ddb-stream-l2-dlq",
                       encryption=sqs.QueueEncryption.KMS_MANAGED,
                       retention_period=Duration.days(4), enforce_ssl=True)
    destroy(dlq_l2)
    table_l2 = stream_table("ItemL2Table", "ddb-stream-l2-items", False)
    fn_l2 = stream_fn("ItemL2TableLambdaFunction", "ddb-stream-l2-processor",
                      {"AWS_NODEJS_CONNECTION_REUSE_ENABLED": "1"})
    fn_l2.add_event_source(stream_source(table_l2, dlq_l2))
    dlq_l2.grant_send_messages(fn_l2)
    table_l2.grant_stream_read(fn_l2)

    dlq_l3 = sqs.Queue(s, "ItemL3TableSqsDlqQueue",
                       queue_name=f"{prefix}-ddb-stream-l3-dlq",
                       encryption=sqs.QueueEncryption.KMS_MANAGED, enforce_ssl=True)
    destroy(dlq_l3)
    table_l3 = stream_table("ItemL3TableDynamoTable", "ddb-stream-l3-items", True)
    fn_l3 = stream_fn("ItemL3TableLambdaFunction", "ddb-stream-l3-processor", {})
    fn_l3.add_event_source(stream_source(table_l3, dlq_l3))
    table_l3.grant_stream_read(fn_l3)
    topic.grant_publish(fn_l2)
    topic.grant_publish(fn_l3)
    exports(
        s,
        itemL2TableLambdaFunctionArn=(fn_l2.function_arn,
                                      "L2 stream processor Lambda function ARN"),
        itemL3TableLambdaFunctionArn=(fn_l3.function_arn,
                                      "L3 stream processor Lambda function ARN"),
        l3TableArn=(table_l3.table_arn, "L3 DynamoDB table ARN"),
        l2TableArn=(table_l2.table_arn, "L2 DynamoDB table ARN"),
        l2TableName=(table_l2.table_name, "L2 DynamoDB table name"),
        l3TableName=(table_l3.table_name, "L3 DynamoDB table name"),
        l2FunctionName=(fn_l2.function_name, "L2 stream processor function name"),
        l3FunctionName=(fn_l3.function_name, "L3 stream processor function name"),
        topicArn=(topic.topic_arn, "SNS topic ARN"),
        l2DLQArn=(dlq_l2.queue_arn, "L2 dead-letter queue ARN"),
        l3DLQArn=(dlq_l3.queue_arn, "L3 dead-letter queue ARN"),
        TableKeyArn=(table_key.key_arn, "Stream tables' encryption key ARN"),
    )


def alb_autoscaling(s: cdk.Stack, prefix: str) -> None:
    vpc = ec2.Vpc(s, "VPC", max_azs=2)
    alb_group = ec2.SecurityGroup(s, "AlbSecurityGroup", vpc=vpc,
                                  description="Security group for internal ALB",
                                  allow_all_outbound=True)
    alb_group.add_ingress_rule(ec2.Peer.ipv4(vpc.vpc_cidr_block), ec2.Port.tcp(80),
                               "Allow HTTP from VPC CIDR only")
    instance_group = ec2.SecurityGroup(s, "InstanceSecurityGroup", vpc=vpc,
                                       description="Security group for ASG instances",
                                       allow_all_outbound=True)
    instance_group.add_ingress_rule(alb_group, ec2.Port.tcp(80),
                                    "Allow HTTP from ALB security group")
    template = ec2.LaunchTemplate(
        s, "LaunchTemplate",
        instance_type=ec2.InstanceType.of(ec2.InstanceClass.BURSTABLE4_GRAVITON,
                                          ec2.InstanceSize.MICRO),
        machine_image=ec2.MachineImage.latest_amazon_linux2023(
            cpu_type=ec2.AmazonLinuxCpuType.ARM_64),
        security_group=instance_group,
        require_imdsv2=True,
    )
    asg = autoscaling.AutoScalingGroup(s, "ASG", vpc=vpc, launch_template=template)
    lb = elbv2.ApplicationLoadBalancer(s, "ALB", vpc=vpc, internet_facing=False,
                                       security_group=alb_group)
    # open=False: the security group admits only the VPC CIDR, never any address.
    listener = lb.add_listener("Listener", port=80, open=False)
    target_group = listener.add_targets("Target", port=80, targets=[asg])
    asg.scale_on_request_count("AModestLoad", target_requests_per_minute=60)
    exports(
        s,
        VpcId=(vpc.vpc_id, "VPC ID"),
        AlbDnsName=(lb.load_balancer_dns_name, "Internal ALB DNS Name"),
        AlbArn=(lb.load_balancer_arn, "ALB ARN"),
        AsgName=(asg.auto_scaling_group_name, "Auto Scaling Group Name"),
        LaunchTemplateId=(template.launch_template_id, "Launch Template ID"),
        TargetGroupArn=(target_group.target_group_arn, "Target Group ARN"),
        ListenerArn=(listener.listener_arn, "Listener ARN"),
    )


def ecs_fargate_efs(s: cdk.Stack, prefix: str) -> None:
    vpc = make_vpc(s, "Vpc", ("Public", PUBLIC), ("Private", PRIVATE), nat_gateways=1)
    cluster = ecs.Cluster(s, "EcsCluster", vpc=vpc)
    file_system = efs.FileSystem(
        s, "EfsFileSystem", vpc=vpc, encrypted=True,
        lifecycle_policy=efs.LifecyclePolicy.AFTER_14_DAYS,
        performance_mode=efs.PerformanceMode.GENERAL_PURPOSE,
        throughput_mode=efs.ThroughputMode.BURSTING,
        removal_policy=DESTROY)
    # Any principal may mount, but only through a mount target inside the VPC.
    file_system.add_to_resource_policy(iam.PolicyStatement(
        actions=["elasticfilesystem:ClientMount"], principals=[iam.AnyPrincipal()],
        conditions={"Bool": {"elasticfilesystem:AccessedViaMountTarget": "true"}}))
    task_definition = ecs.FargateTaskDefinition(
        s, "TaskDefinition", memory_limit_mib=512, cpu=256,
        volumes=[ecs.Volume(name="uploads",
                            efs_volume_configuration=ecs.EfsVolumeConfiguration(
                                file_system_id=file_system.file_system_id))])
    container = ecs.ContainerDefinition(
        s, "ContainerDefinition",
        image=ecs.ContainerImage.from_registry("public.ecr.aws/nginx/nginx:1.29"),
        task_definition=task_definition,
        logging=ecs.LogDrivers.aws_logs(stream_prefix="ecs-efs"))
    container.add_mount_points(ecs.MountPoint(source_volume="uploads",
                                              container_path="/uploads", read_only=False))
    container.add_port_mappings(ecs.PortMapping(container_port=80))
    service = ecs_patterns.ApplicationLoadBalancedFargateService(
        s, "Service", cluster=cluster, task_definition=task_definition, desired_count=2,
        public_load_balancer=False,
        # The listener's security group admits no address; the ALB serves only the VPC.
        open_listener=False)
    service.load_balancer.connections.allow_from(ec2.Peer.ipv4(vpc.vpc_cidr_block),
                                                 ec2.Port.tcp(80),
                                                 "HTTP from inside the VPC")
    service.target_group.set_attribute("deregistration_delay.timeout_seconds", "30")
    file_system.grant_root_access(service.task_definition.task_role.grant_principal)
    file_system.connections.allow_default_port_from(service.service.connections)
    exports(
        s,
        VpcId=(vpc.vpc_id, "VPC ID"),
        EcsClusterName=(cluster.cluster_name, "ECS Cluster Name"),
        EcsClusterArn=(cluster.cluster_arn, "ECS Cluster ARN"),
        ServiceName=(service.service.service_name, "ECS Fargate Service Name"),
        TaskDefinitionArn=(task_definition.task_definition_arn, "Fargate Task Definition ARN"),
        EfsFileSystemId=(file_system.file_system_id, "EFS Filesystem ID"),
        AlbDnsName=(service.load_balancer.load_balancer_dns_name, "Internal ALB DNS Name"),
        AlbArn=(service.load_balancer.load_balancer_arn, "ALB ARN"),
        TargetGroupArn=(service.target_group.target_group_arn, "Target Group ARN"),
    )


def glue_etl(s: cdk.Stack, prefix: str) -> None:
    job_name = f"{prefix}-etl-job"
    repository = codecommit.Repository(s, "EtlRepository",
                                       repository_name=f"{prefix}-etl-repository",
                                       description="ETL source code repository for Glue jobs")
    destroy(repository)
    key = kms.Key(s, "PipelineArtifactStoreEncryptionKey",
                  removal_policy=DESTROY, enable_key_rotation=True)
    bucket = s3.Bucket(s, "PipelineArtifactStoreBucket",
                       removal_policy=DESTROY, auto_delete_objects=True,
                       encryption=s3.BucketEncryption.KMS, encryption_key=key,
                       block_public_access=s3.BlockPublicAccess.BLOCK_ALL,
                       server_access_logs_prefix="access-logs", enforce_ssl=True)
    glue_role = iam.Role(s, "GlueRole", assumed_by=iam.ServicePrincipal("glue.amazonaws.com"))
    job_arn = f"arn:{s.partition}:glue:{s.region}:{s.account}:job/{job_name}*"
    glue_role.add_to_principal_policy(iam.PolicyStatement(
        actions=["glue:CreateJob", "glue:StartJobRun"], resources=[job_arn]))
    key.grant_encrypt_decrypt(glue_role)
    bucket.grant_read_write(glue_role)
    launcher = function(s, "EtlLaunchFunction", "glue-etl-launch", handler="index.lambda_handler",
                        runtime=lambda_.Runtime.PYTHON_3_12,
                        environment={"REPOSITORY_NAME": repository.repository_name,
                                     "FILENAME": "etl.py"},
                        timeout=Duration.minutes(5))
    launcher.role.add_to_principal_policy(iam.PolicyStatement(
        actions=["iam:PassRole"], resources=[glue_role.role_arn]))
    launcher.role.add_to_principal_policy(iam.PolicyStatement(
        actions=["glue:CreateJob", "glue:StartJobRun"], resources=[job_arn]))
    repository.grant_read(launcher)
    bucket.grant_read_write(launcher.role)
    key.grant_encrypt_decrypt(launcher.role)
    source_artifact = codepipeline.Artifact()
    pipeline = codepipeline.Pipeline(
        s, "Pipeline",
        pipeline_name=f"{prefix}-glue-etl",
        artifact_bucket=bucket,
        enable_key_rotation=True,
        pipeline_type=codepipeline.PipelineType.V2,
        stages=[
            codepipeline.StageProps(stage_name="Source", actions=[
                cpactions.CodeCommitSourceAction(action_name="Source", repository=repository,
                                                 branch="main", output=source_artifact)]),
            codepipeline.StageProps(stage_name="Deploy", actions=[
                cpactions.LambdaInvokeAction(
                    action_name="Deploy", lambda_=launcher, inputs=[source_artifact],
                    user_parameters={"glue_job_name": job_name,
                                     "glue_role": glue_role.role_name})]),
        ],
    )
    destroy(pipeline)
    # The pipeline writes artifacts into the bucket: it is deleted before the bucket empties.
    pipeline.node.add_dependency(auto_delete_of(bucket))
    repository.grant_pull(pipeline.role)
    launcher.grant_invoke(pipeline.role)
    key.grant_encrypt_decrypt(pipeline.role)
    exports(
        s,
        PipelineName=(pipeline.pipeline_name, "CodePipeline name"),
        PipelineArn=(pipeline.pipeline_arn, "CodePipeline ARN"),
        CodeCommitRepoName=(repository.repository_name, "CodeCommit ETL repository name"),
        CodeCommitRepoArn=(repository.repository_arn, "CodeCommit ETL repository ARN"),
        GlueJobName=(job_name, "Glue ETL job name pattern"),
        LambdaFunctionName=(launcher.function_name, "ETL launch Lambda function name"),
        ArtifactBucketName=(bucket.bucket_name, "S3 artifact bucket name"),
        ArtifactKeyArn=(key.key_arn, "Artifact store encryption key ARN"),
    )


def cfn_custom_resource(s: cdk.Stack, prefix: str) -> None:
    fn = lambda_.SingletonFunction(
        s, "CustomResourceHandler",
        uuid="f7d4f730-4ee1-11e8-9c2d-fa7ae01bbebc",
        code=asset("cfn-custom-resource-handler"),
        handler="index.main",
        timeout=Duration.seconds(300),
        runtime=lambda_.Runtime.PYTHON_3_12,
    )
    provider = cr.Provider(s, "Provider", on_event_handler=fn)
    resource = cdk.CustomResource(
        s, "Resource", service_token=provider.service_token,
        properties={"message": f"Hello from custom resource in {s.account}-{s.region}"})
    exports(
        s,
        FunctionName=(fn.function_name, "Custom resource handler function name"),
        CustomResourceResponse=(resource.get_att_string("Response"),
                                "Response from custom resource"),
        ServiceToken=(provider.service_token, "Custom resource provider service token"),
    )


def cw_dashboard(s: cdk.Stack, prefix: str) -> None:
    dashboard_name = f"{prefix}-lambda-dashboard"
    fn = function(s, "SampleLambda", "cloudwatch-dashboard-sample",
                  function_name=f"{prefix}-dashboard-sample", runtime=lambda_.Runtime.PYTHON_3_12,
                  memory_size=512, timeout=Duration.seconds(10))
    dashboard = cloudwatch.Dashboard(s, "LambdaDashboard", dashboard_name=dashboard_name)
    dashboard.add_widgets(cloudwatch.TextWidget(markdown=f"# Dashboard: {fn.function_name}",
                                                height=1, width=24))
    for title, metric in (("Invocations", fn.metric_invocations()),
                          ("Errors", fn.metric_errors()),
                          ("Duration", fn.metric_duration()),
                          ("Throttles", fn.metric_throttles())):
        dashboard.add_widgets(cloudwatch.GraphWidget(title=title, left=[metric], width=24))
    dashboard.add_widgets(cloudwatch.LogQueryWidget(
        log_group_names=[fn.log_group.log_group_name],
        query_lines=["fields @timestamp, @message", "sort @timestamp desc", "limit 20"],
        width=24))
    exports(
        s,
        DashboardName=(dashboard_name, "CloudWatch Dashboard name"),
        DashboardArn=(dashboard.dashboard_arn, "CloudWatch Dashboard ARN"),
        FunctionName=(fn.function_name, "Sample Lambda function name"),
        FunctionArn=(fn.function_arn, "Sample Lambda function ARN"),
    )


def ec2_instance_product(scope, construct_id: str) -> servicecatalog.ProductStack:
    """The product's template: an instance in a VPC with no route to or from the internet."""
    s = servicecatalog.ProductStack(scope, construct_id)
    vpc = make_vpc(s, "VPC", ("isolated", ISOLATED), max_azs=None,
                   restrict_default_security_group=False)
    role = iam.Role(s, "ec2Role", assumed_by=iam.ServicePrincipal("ec2.amazonaws.com"))
    role.add_managed_policy(
        iam.ManagedPolicy.from_aws_managed_policy_name("AmazonSSMManagedInstanceCore"))
    instance_type = cdk.CfnParameter(s, "InstanceType", type="String",
                                     description="The instance type of an EC2 instance.")
    instance = ec2.Instance(
        s, "Instance", vpc=vpc,
        instance_type=ec2.InstanceType(instance_type.value_as_string),
        machine_image=ec2.AmazonLinuxImage(
            generation=ec2.AmazonLinuxGeneration.AMAZON_LINUX_2023,
            cpu_type=ec2.AmazonLinuxCpuType.ARM_64),
        allow_all_outbound=True, role=role)
    cdk.CfnOutput(s, "IP Address", value=instance.instance_private_ip)
    return s


def service_catalog(s: cdk.Stack, prefix: str) -> None:
    portfolio = servicecatalog.Portfolio(s, "Portfolio",
                                         display_name=f"{prefix} EC2 Portfolio",
                                         provider_name="IT Services",
                                         description="Portfolio containing EC2 instance products")
    product_name = f"{prefix}-ec2-instance"
    product = servicecatalog.CloudFormationProduct(
        s, "Ec2Product",
        product_name=product_name,
        owner="IT Services",
        description="Provision an EC2 instance in a private VPC",
        product_versions=[
            servicecatalog.CloudFormationProductVersion(
                product_version_name=version,
                cloud_formation_template=servicecatalog.CloudFormationTemplate.
                from_product_stack(ec2_instance_product(s, construct)),
                description="A VPC containing an EC2 Instance")
            for version, construct in (("v1", "Ec2InstanceProduct"),
                                       ("v2", "Ec2InstanceProductV2"))
        ],
    )
    portfolio.constrain_cloud_formation_parameters(product, rule=servicecatalog.TemplateRule(
        rule_name="EC2InstanceTypes",
        assertions=[servicecatalog.TemplateRuleAssertion(
            assert_=cdk.Fn.condition_contains(["t4g.micro", "t4g.small"],
                                              cdk.Fn.ref("InstanceType")),
            description="For test environment, valid instance types are t4g.micro or "
                        "t4g.small")],
    ))
    portfolio.add_product(product)
    # The estate never provisions the product, so the launch role holds no policy.
    launch_role = iam.Role(
        s, "LaunchRole", role_name=f"{prefix}-sc-launch",
        assumed_by=iam.ServicePrincipal("servicecatalog.amazonaws.com"))
    portfolio.set_local_launch_role(product, launch_role)
    dev_role = iam.Role(s, "DevRole", assumed_by=iam.AccountRootPrincipal(),
                        role_name=f"{prefix}-Developer")
    portfolio.give_access_to_role(dev_role)
    group = iam.Group(s, "TestGroup", group_name=f"{prefix}-Testers")
    portfolio.give_access_to_group(group)
    topic = sns.Topic(s, "LaunchNotificationTopic",
                      topic_name=f"{prefix}-sc-launch-notifications", enforce_ssl=True)
    destroy(topic)
    portfolio.notify_on_stack_events(product, topic)
    tag_options = servicecatalog.TagOptions(s, "TagOptions", allowed_values_for_tags={
        "Environment": ["dev", "staging", "prod"], "CostCenter": ["100", "200", "300"]})
    portfolio.associate_tag_options(tag_options)
    exports(
        s,
        PortfolioName=(portfolio.node.id, "Service Catalog Portfolio construct ID"),
        PortfolioId=(portfolio.portfolio_id, "Service Catalog Portfolio ID"),
        ProductName=(product_name, "Service Catalog Product name"),
        ProductId=(product.product_id, "Service Catalog Product ID"),
        LaunchRoleArn=(launch_role.role_arn, "Launch role ARN"),
        DevRoleArn=(dev_role.role_arn, "Developer role ARN"),
        TestGroupName=(group.group_name, "Testers group name"),
        TestGroupArn=(group.group_arn, "Testers group ARN"),
        NotificationTopicArn=(topic.topic_arn, "Launch notification SNS topic ARN"),
    )


def sfn_express(s: cdk.Stack, prefix: str) -> None:
    log_group = logs.LogGroup(s, "StateMachineLogGroup",
                              log_group_name=f"/aws/vendedlogs/states/{prefix}-express-sfn",
                              retention=logs.RetentionDays.ONE_WEEK,
                              removal_policy=DESTROY)
    machine = sfn.StateMachine(
        s, "ExpressStateMachine",
        state_machine_name=f"{prefix}-express-sfn",
        state_machine_type=sfn.StateMachineType.EXPRESS,
        definition_body=sfn.DefinitionBody.from_file(
            str(_ASSETS / "stepfunctions-external-asl" / "workflow.json")),
        logs=sfn.LogOptions(destination=log_group, level=sfn.LogLevel.ALL,
                            include_execution_data=True),
        removal_policy=DESTROY,
    )
    log_group.grant_write(machine.role)
    api = private_api(s, "StepFuncApi", rest_api_name=f"{prefix}-StepFuncApi",
                      description="Step Functions Express API",
                      endpoint_types=[apigateway.EndpointType.REGIONAL])
    key = api_key_plan(s, prefix, "ApiKey", "UsagePlan", None, throttle=False)
    api.root.add_resource("orders").add_method(
        "GET", apigateway.StepFunctionsIntegration.start_execution(machine),
        api_key_required=True)
    exports(
        s,
        StateMachineName=(machine.state_machine_name, "Express State Machine name"),
        StateMachineArn=(machine.state_machine_arn, "Express State Machine ARN"),
        ApiId=(api.rest_api_id, "API Gateway REST API ID"),
        ApiKeyId=(key.key_id, "API Key ID"),
        LogGroupName=(log_group.log_group_name, "State Machine log group name"),
    )


def rds_aurora(s: cdk.Stack, prefix: str) -> None:
    vpc = make_vpc(s, "AuroraVpc", ("Public", PUBLIC), ("Private", PRIVATE), nat_gateways=1)
    group = ec2.SecurityGroup(s, "DbSecurityGroup", vpc=vpc,
                              description="Security group for Aurora PostgreSQL cluster",
                              allow_all_outbound=True)
    group.add_ingress_rule(ec2.Peer.ipv4(vpc.vpc_cidr_block), ec2.Port.tcp(5432),
                           "Allow PostgreSQL from VPC CIDR")
    cluster = rds.DatabaseCluster(
        s, "AuroraCluster",
        engine=rds.DatabaseClusterEngine.aurora_postgres(
            version=rds.AuroraPostgresEngineVersion.VER_16_8),
        vpc=vpc,
        vpc_subnets=ec2.SubnetSelection(subnet_type=PRIVATE),
        security_groups=[group],
        writer=rds.ClusterInstance.serverless_v2("writer"),
        serverless_v2_min_capacity=0.5,
        serverless_v2_max_capacity=1,
        default_database_name="appdb",
        credentials=rds.Credentials.from_generated_secret("dbadmin"),
        deletion_protection=False,
        storage_encrypted=True,
        removal_policy=DESTROY,
        enable_data_api=True,
    )
    query = function(s, "QueryFunction", "rds-aurora-query", function_name=f"{prefix}-aurora-query",
                     environment={"CLUSTER_ARN": cluster.cluster_arn,
                                  "SECRET_ARN": cluster.secret.secret_arn,
                                  "DATABASE_NAME": "appdb"},
                     timeout=Duration.seconds(30))
    query.add_to_role_policy(iam.PolicyStatement(
        actions=["rds-data:ExecuteStatement", "rds-data:BatchExecuteStatement"],
        resources=[cluster.cluster_arn]))
    cluster.secret.grant_read(query)
    exports(
        s,
        VpcId=(vpc.vpc_id, "VPC ID"),
        ClusterEndpoint=(cluster.cluster_endpoint.hostname, "Aurora cluster endpoint"),
        ClusterArn=(cluster.cluster_arn, "Aurora cluster ARN"),
        ClusterIdentifier=(cluster.cluster_identifier, "Aurora cluster identifier"),
        SecretArn=(cluster.secret.secret_arn, "Database credentials secret ARN"),
        DatabaseName=("appdb", "Default database name"),
        FunctionName=(query.function_name, "Query Lambda function name"),
        FunctionArn=(query.function_arn, "Query Lambda function ARN"),
        SecurityGroupId=(group.security_group_id, "DB security group ID"),
        EngineVersion=("16.8", "Aurora PostgreSQL engine version"),
    )


#: Every stack of the estate: its id's part and the function that populates it.
STACKS = {
    "AppRoles": app_roles,
    "LambdaCron": lambda_cron,
    "LambdaLayer": lambda_layer,
    "JobPoller": job_poller,
    "Rekognition": rekognition,
    "DnsFirewall": dns_firewall,
    "SsmDocAssoc": ssm_doc_assoc,
    "S3SnsChain": s3_sns_chain,
    "S3EventNotif": s3_event_notif,
    "LexBot": lex_bot,
    "ApiTokenAuth": api_token_auth,
    "CognitoApi": cognito_api,
    "ApiAsyncLambda": api_async_lambda,
    "ApiCrudDdb": api_crud_ddb,
    "ApiWidgets": api_widgets,
    "ApiParallelSfn": api_parallel_sfn,
    "ApiWebsocket": api_websocket,
    "BatchOpenmp": batch_openmp,
    "AppSyncCars": app_sync_cars,
    "EventBridgeLambda": event_bridge_lambda,
    "CloudFrontFns": cloud_front_fns,
    "BackupS3": backup_s3,
    "WafRegional": waf_regional,
    "Ec2Instance": ec2_instance,
    "Ec2Connect": ec2_connect,
    "ImageBuilder": image_builder,
    "CodePipelineDeploy": code_pipeline_deploy,
    "TransferSftp": transfer_sftp,
    "R53Resolver": r53_resolver,
    "RabbitMq": rabbit_mq,
    "DdbStreamSns": ddb_stream_sns,
    "AlbAutoscaling": alb_autoscaling,
    "EcsFargateEfs": ecs_fargate_efs,
    "GlueEtl": glue_etl,
    "CfnCustomResource": cfn_custom_resource,
    "CwDashboard": cw_dashboard,
    "ServiceCatalog": service_catalog,
    "SfnExpress": sfn_express,
    "RdsAurora": rds_aurora,
}


def build(app: cdk.App) -> None:
    """Every stack of the estate; none references another, so they deploy in any order."""
    ctx = app.node.try_get_context
    prefix = ctx("prefix")
    env = cdk.Environment(account=ctx("account"), region=ctx("region"))
    for part, populate in STACKS.items():
        populate(cdk.Stack(app, f"{prefix}-{part}", env=env,
                           synthesizer=cdk.DefaultStackSynthesizer(qualifier=ctx("qualifier"))),
                 prefix)


app = cdk.App()
# Every VPC's zone lookup is answered from context, so synth makes no AWS call.
app.node.set_context(
    f"availability-zones:account={app.node.try_get_context('account')}"
    f":region={app.node.try_get_context('region')}",
    app.node.try_get_context("azs").split(","),
)
build(app)
app.synth()
