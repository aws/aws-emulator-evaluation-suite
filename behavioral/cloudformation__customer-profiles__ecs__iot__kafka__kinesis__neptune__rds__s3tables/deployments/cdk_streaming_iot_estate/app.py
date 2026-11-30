#!/usr/bin/env python3
"""A ten-stack streaming and IoT estate.

Customer Profiles, an ETL bucket, IoT, EventBridge, ECS on EC2, Kinesis, MySQL with S3 Tables, MSK
and Neptune, plus a set of access roles.

Nothing is reachable from outside the account: every VPC subnet that holds a resource is isolated,
every security group admits only its VPC CIDR or a named source group, the ECS instance reaches
ECS through interface endpoints instead of a public IP, and the databases are private.

Context:
  account, region -- the environment
  prefix          -- stack ids are "<prefix>-<Part>"; every fixed physical name starts with it
  qualifier       -- bootstrap qualifier (the bucket seeds and custom-resource handlers are assets)
  azs             -- comma-separated availability zones, the answer to the VPCs' zone lookup
  s3_prefix_list  -- the region's S3 managed prefix list id
"""
import hashlib
from pathlib import Path

import aws_cdk as cdk
from aws_cdk import Duration, RemovalPolicy
from aws_cdk import aws_autoscaling as autoscaling
from aws_cdk import aws_customerprofiles as customerprofiles
from aws_cdk import aws_ec2 as ec2
from aws_cdk import aws_ecs as ecs
from aws_cdk import aws_events as events
from aws_cdk import aws_iam as iam
from aws_cdk import aws_iot as iot
from aws_cdk import aws_kinesis as kinesis
from aws_cdk import aws_lambda as lambda_
from aws_cdk import aws_logs as logs
from aws_cdk import aws_msk as msk
from aws_cdk import aws_neptune as neptune
from aws_cdk import aws_rds as rds
from aws_cdk import aws_s3 as s3
from aws_cdk import aws_s3_deployment as s3deploy
from aws_cdk import aws_s3tables as s3tables

_HERE = Path(__file__).resolve().parent
_AUTO_DELETE_PROVIDER = "Custom::S3AutoDeleteObjectsCustomResourceProvider"


def export(stack: cdk.Stack, name: str, value: str, description: str | None = None) -> None:
    """An output exported as "<stack name>-<name>"."""
    cdk.CfnOutput(stack, name, value=value, export_name=f"{stack.stack_name}-{name}",
                  description=description)


def _secure_bucket(stack: cdk.Stack, construct_id: str) -> s3.Bucket:
    """A private, SSE-S3, TLS-only bucket deleted with its objects.

    The auto-delete handler's role also gets identity-based S3 grants, so emptying the bucket
    does not depend on the bucket policy still naming that role at delete time.
    """
    bucket = s3.Bucket(
        stack, construct_id,
        removal_policy=RemovalPolicy.DESTROY,
        auto_delete_objects=True,
        enforce_ssl=True,
        block_public_access=s3.BlockPublicAccess.BLOCK_ALL,
        encryption=s3.BucketEncryption.S3_MANAGED,
    )
    provider = stack.node.try_find_child(_AUTO_DELETE_PROVIDER)
    if provider is not None:
        provider.add_to_role_policy({
            "Effect": "Allow",
            "Action": ["s3:GetBucket*", "s3:List*", "s3:DeleteObject*", "s3:PutBucketPolicy"],
            "Resource": [bucket.bucket_arn, f"{bucket.bucket_arn}/*"],
        })
    return bucket


def _isolated_vpc(stack: cdk.Stack, construct_id: str, cidr: str, max_azs: int,
                  public: bool = False) -> ec2.Vpc:
    """A VPC without NAT gateways whose resources sit in isolated subnets."""
    subnets = [ec2.SubnetConfiguration(name="private", cidr_mask=24,
                                       subnet_type=ec2.SubnetType.PRIVATE_ISOLATED)]
    if public:
        subnets.insert(0, ec2.SubnetConfiguration(name="public", cidr_mask=24,
                                                  subnet_type=ec2.SubnetType.PUBLIC))
    return ec2.Vpc(
        stack, construct_id,
        ip_addresses=ec2.IpAddresses.cidr(cidr),
        max_azs=max_azs,
        nat_gateways=0,
        subnet_configuration=subnets,
        restrict_default_security_group=False,
    )


def _account_numbers(prefix: str) -> tuple[str, str]:
    """Two synthetic 12-digit account numbers derived from the run's prefix."""
    digest = hashlib.sha256(prefix.encode()).hexdigest()
    return tuple("7" + f"{int(digest[i:i + 16], 16) % 10 ** 11:011d}" for i in (0, 16))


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

        readonly = iam.Role(
            self, "ReadOnlyRole",
            role_name=f"{prefix}-readonly",
            assumed_by=iam.AccountPrincipal(account_id),
            managed_policies=[
                iam.ManagedPolicy.from_aws_managed_policy_name("ReadOnlyAccess"),
                iam.ManagedPolicy.from_aws_managed_policy_name("AmazonS3TablesReadOnlyAccess"),
                vectors_read_only,
            ],
        )

        # The operator role reads the account; it is never granted write or administrator access.
        admin = iam.Role(
            self, "AdminRole",
            role_name=f"{prefix}-admin",
            assumed_by=iam.AccountPrincipal(account_id),
            managed_policies=[
                iam.ManagedPolicy.from_aws_managed_policy_name("ReadOnlyAccess"),
            ],
        )

        # Bedrock's service role: nothing in the estate invokes a model, so it holds no policy.
        bedrock = iam.Role(
            self, "BedrockRole",
            role_name=f"{prefix}-bedrock",
            assumed_by=iam.ServicePrincipal("bedrock.amazonaws.com"),
        )

        export(self, "ReadOnlyRoleName", readonly.role_name)
        export(self, "AdminRoleName", admin.role_name)
        export(self, "BedrockRoleName", bedrock.role_name)
        export(self, "VectorsPolicyName", vectors_read_only.managed_policy_name)


class ConnectStack(cdk.Stack):
    """A Customer Profiles domain and the two account numbers looked up in it."""

    def __init__(self, scope, construct_id, *, prefix: str, **kwargs):
        super().__init__(scope, construct_id, **kwargs)

        domain = customerprofiles.CfnDomain(
            self, "ProfilesDomain",
            domain_name=f"{prefix}-profiles",
            default_expiration_days=366,
        )
        domain.apply_removal_policy(RemovalPolicy.DESTROY)

        first, second = _account_numbers(prefix)
        export(self, "ProfilesDomainName", domain.domain_name, "Customer Profiles domain")
        export(self, "AccountId1", first, "First account number to look up")
        export(self, "AccountId2", second, "Second account number to look up")


class S3EtlStack(cdk.Stack):
    """A bucket seeded with three CSV files under raw/."""

    def __init__(self, scope, construct_id, **kwargs):
        super().__init__(scope, construct_id, **kwargs)

        bucket = _secure_bucket(self, "EtlBucket")
        s3deploy.BucketDeployment(
            self, "SeedCsvs",
            destination_bucket=bucket,
            destination_key_prefix="raw/",
            sources=[
                s3deploy.Source.data(
                    "orders_2026_01.csv",
                    "order_id,customer_id,total\n1,42,99.95\n2,17,12.50\n3,99,7.25\n",
                ),
                s3deploy.Source.data(
                    "orders_2026_02.csv",
                    "order_id,customer_id,total\n4,42,42.00\n5,17,18.99\n",
                ),
                s3deploy.Source.data(
                    "orders_2026_03.csv",
                    "order_id,customer_id,total\n6,99,1.99\n7,42,250.00\n8,17,8.49\n",
                ),
            ],
        )

        export(self, "ETLBucketName", bucket.bucket_name, "Source CSV bucket")
        export(self, "SomeFolderName", "converted/", "Output folder for .xlsx")


class IotStack(cdk.Stack):
    """An IPv4-only IoT data interface endpoint in an isolated VPC, and one thing."""

    def __init__(self, scope, construct_id, *, prefix: str, **kwargs):
        super().__init__(scope, construct_id, **kwargs)

        vpc = _isolated_vpc(self, "IotVpc", "10.40.0.0/16", 3)
        sg = ec2.SecurityGroup(
            self, "IotVpceSg", vpc=vpc,
            description="Allow HTTPS from inside the VPC to the IoT data VPCE",
            allow_all_outbound=False,
        )
        sg.add_ingress_rule(ec2.Peer.ipv4(vpc.vpc_cidr_block), ec2.Port.tcp(443), "HTTPS from VPC")

        # iot.data has no private DNS name, so private DNS stays off.
        endpoint = ec2.InterfaceVpcEndpoint(
            self, "IotDataVpce",
            vpc=vpc,
            service=ec2.InterfaceVpcEndpointService(f"com.amazonaws.{self.region}.iot.data", 443),
            ip_address_type=ec2.VpcEndpointIpAddressType.IPV4,
            private_dns_enabled=False,
            subnets=ec2.SubnetSelection(subnet_type=ec2.SubnetType.PRIVATE_ISOLATED),
            security_groups=[sg],
        )

        thing = iot.CfnThing(self, "AppThing", thing_name=f"{prefix}-thing")
        thing.apply_removal_policy(RemovalPolicy.DESTROY)

        export(self, "ThingName", thing.thing_name, "IoT thing name")
        export(self, "VPCEndpoint", endpoint.vpc_endpoint_id, "IPv4-only IoT data VPC endpoint id")
        export(self, "VpcId", vpc.vpc_id, "VPC hosting the endpoint")


class EventBridgeStack(cdk.Stack):
    """A custom bus for health events, an export bucket and the exporter's role."""

    def __init__(self, scope, construct_id, *, prefix: str, **kwargs):
        super().__init__(scope, construct_id, **kwargs)

        bus = events.EventBus(self, "HealthBus", event_bus_name=f"{prefix}-health-events")
        bus.apply_removal_policy(RemovalPolicy.DESTROY)

        export_bucket = _secure_bucket(self, "HealthExportBucket")

        role = iam.Role(
            self, "HealthExportRole",
            role_name=f"{prefix}-health-export",
            assumed_by=iam.ServicePrincipal("lambda.amazonaws.com"),
            managed_policies=[
                iam.ManagedPolicy.from_aws_managed_policy_name(
                    "service-role/AWSLambdaBasicExecutionRole"),
            ],
        )
        role.add_to_policy(iam.PolicyStatement(
            actions=["health:DescribeEvents", "health:DescribeEventDetails",
                     "health:DescribeAffectedEntities"],
            resources=["*"],
        ))
        export_bucket.grant_write(role)

        export(self, "EventBusName", bus.event_bus_name, "Custom Health event bus")
        export(self, "ExportBucketName", export_bucket.bucket_name, "S3 bucket for JSON exports")
        export(self, "HealthRoleName", role.role_name, "IAM role for the exporter function")


class EcsStack(cdk.Stack):
    """An ECS cluster with one t3.micro container instance from a fixed-size ASG."""

    def __init__(self, scope, construct_id, *, prefix: str, **kwargs):
        super().__init__(scope, construct_id, **kwargs)

        vpc = _isolated_vpc(self, "EcsVpc", "10.50.0.0/16", 2, public=True)
        # The instance has no public IP; it reaches ECS through these endpoints.
        endpoint_sg = ec2.SecurityGroup(
            self, "EcsEndpointSg", vpc=vpc,
            description="HTTPS from inside the VPC to the ECS endpoints",
            allow_all_outbound=False,
        )
        endpoint_sg.add_ingress_rule(ec2.Peer.ipv4(vpc.vpc_cidr_block), ec2.Port.tcp(443),
                                     "HTTPS from VPC")
        for name, service in (("Ecs", ec2.InterfaceVpcEndpointAwsService.ECS),
                              ("EcsAgent", ec2.InterfaceVpcEndpointAwsService.ECS_AGENT),
                              ("EcsTelemetry", ec2.InterfaceVpcEndpointAwsService.ECS_TELEMETRY)):
            vpc.add_interface_endpoint(
                f"{name}Endpoint", service=service, private_dns_enabled=True,
                subnets=ec2.SubnetSelection(subnet_type=ec2.SubnetType.PRIVATE_ISOLATED),
                security_groups=[endpoint_sg],
            )

        cluster = ecs.Cluster(self, "EcsCluster", vpc=vpc, cluster_name=f"{prefix}-cluster")

        instance_role = iam.Role(
            self, "EcsInstanceRole",
            assumed_by=iam.ServicePrincipal("ec2.amazonaws.com"),
            managed_policies=[
                iam.ManagedPolicy.from_aws_managed_policy_name(
                    "service-role/AmazonEC2ContainerServiceforEC2Role"),
                iam.ManagedPolicy.from_aws_managed_policy_name("AmazonSSMManagedInstanceCore"),
            ],
        )

        launch_template_name = f"{prefix}-lt"
        launch_template = ec2.LaunchTemplate(
            self, "EcsLaunchTemplate",
            launch_template_name=launch_template_name,
            instance_type=ec2.InstanceType.of(ec2.InstanceClass.T3, ec2.InstanceSize.MICRO),
            machine_image=ecs.EcsOptimizedImage.amazon_linux2023(),
            role=instance_role,
            security_group=ec2.SecurityGroup(self, "EcsInstanceSg", vpc=vpc,
                                             allow_all_outbound=True),
            user_data=ec2.UserData.custom(
                f"#!/bin/bash\necho ECS_CLUSTER={cluster.cluster_name} >> /etc/ecs/ecs.config\n"),
            require_imdsv2=True,
        )

        asg = autoscaling.AutoScalingGroup(
            self, "EcsAsg",
            auto_scaling_group_name=f"{prefix}-asg",
            vpc=vpc,
            vpc_subnets=ec2.SubnetSelection(subnet_type=ec2.SubnetType.PRIVATE_ISOLATED),
            launch_template=launch_template,
            min_capacity=1,
            max_capacity=1,
            desired_capacity=1,
        )

        capacity_provider = ecs.AsgCapacityProvider(
            self, "EcsCapacityProvider",
            auto_scaling_group=asg,
            enable_managed_scaling=False,
            enable_managed_termination_protection=False,
        )
        cluster.add_asg_capacity_provider(capacity_provider)

        export(self, "ASGName", asg.auto_scaling_group_name, "ECS-EC2 ASG")
        export(self, "LaunchTemplate", launch_template_name, "ECS-EC2 launch template")
        export(self, "ClusterName", cluster.cluster_name, "ECS cluster name")
        export(self, "CapacityProviderName", capacity_provider.capacity_provider_name)
        export(self, "VpcId", vpc.vpc_id)


class KinesisStack(cdk.Stack):
    """A one-shard stream, an Iceberg sink bucket and the role a delivery stream assumes."""

    def __init__(self, scope, construct_id, *, prefix: str, **kwargs):
        super().__init__(scope, construct_id, **kwargs)

        stream = kinesis.Stream(
            self, "KdsStream",
            stream_name=f"{prefix}-stream",
            shard_count=1,
            retention_period=Duration.hours(24),
            stream_mode=kinesis.StreamMode.PROVISIONED,
            removal_policy=RemovalPolicy.DESTROY,
        )

        sink = _secure_bucket(self, "IcebergSink")

        firehose_role = iam.Role(
            self, "FirehoseRole",
            role_name=f"{prefix}-firehose-iceberg",
            assumed_by=iam.ServicePrincipal("firehose.amazonaws.com"),
        )
        # No delivery stream assumes the role, so it only reads the stream, the sink and Glue.
        stream.grant_read(firehose_role)
        sink.grant_read(firehose_role)
        firehose_role.add_to_policy(iam.PolicyStatement(
            actions=["glue:GetTable", "glue:GetTableVersion", "glue:GetTableVersions",
                     "glue:GetDatabase"],
            resources=["*"],
        ))

        export(self, "KinesisStreamName", stream.stream_name, "KDS source stream")
        export(self, "S3BucketName", sink.bucket_name, "Iceberg destination bucket")
        export(self, "FirehoseRoleName", firehose_role.role_name, "Role Firehose assumes")


class RdsDmsStack(cdk.Stack):
    """A private MySQL instance with ROW binlogs, an S3 Tables bucket and a DMS role."""

    def __init__(self, scope, construct_id, *, prefix: str, **kwargs):
        super().__init__(scope, construct_id, **kwargs)

        vpc = _isolated_vpc(self, "RdsVpc", "10.60.0.0/16", 2, public=True)
        subnet_group = rds.SubnetGroup(
            self, "DbSubnetGroup", vpc=vpc,
            description="Subnet group for the MySQL instance",
            vpc_subnets=ec2.SubnetSelection(subnet_type=ec2.SubnetType.PRIVATE_ISOLATED),
        )
        engine = rds.DatabaseInstanceEngine.mysql(version=rds.MysqlEngineVersion.VER_8_0)
        parameter_group = rds.ParameterGroup(
            self, "AppMysqlParams",
            engine=engine,
            description="ROW-based binlog so DMS CDC can tail the MySQL binlog",
            parameters={"binlog_format": "ROW", "binlog_row_image": "FULL"},
        )
        db_sg = ec2.SecurityGroup(
            self, "DbSg", vpc=vpc,
            description="Permits MySQL traffic from inside the VPC",
            allow_all_outbound=False,
        )
        db_sg.add_ingress_rule(ec2.Peer.ipv4(vpc.vpc_cidr_block), ec2.Port.tcp(3306),
                               "MySQL from VPC")

        db = rds.DatabaseInstance(
            self, "AppMysql",
            engine=engine,
            instance_type=ec2.InstanceType.of(ec2.InstanceClass.T3, ec2.InstanceSize.MICRO),
            vpc=vpc,
            subnet_group=subnet_group,
            security_groups=[db_sg],
            parameter_group=parameter_group,
            database_name="testdb",
            credentials=rds.Credentials.from_generated_secret(
                "admin", secret_name=f"{prefix}-mysql-creds"),
            allocated_storage=20,
            storage_type=rds.StorageType.GP2,
            multi_az=False,
            backup_retention=Duration.days(1),
            deletion_protection=False,
            removal_policy=RemovalPolicy.DESTROY,
            publicly_accessible=False,
        )

        tables_bucket = s3tables.CfnTableBucket(self, "TablesBucket",
                                                table_bucket_name=f"{prefix}-tables")
        tables_bucket.apply_removal_policy(RemovalPolicy.DESTROY)

        # DMS's role: the estate runs no replication task, so it holds no policy.
        zero_etl_role = iam.Role(
            self, "ZeroEtlRole",
            role_name=f"{prefix}-zero-etl",
            assumed_by=iam.ServicePrincipal("dms.amazonaws.com"),
        )

        export(self, "MySQLInstanceId", db.instance_identifier)
        export(self, "MySQLEndpoint", db.db_instance_endpoint_address, "RDS MySQL endpoint")
        export(self, "MySQLPort", db.db_instance_endpoint_port, "RDS MySQL port")
        export(self, "MySQLSecretArn", db.secret.secret_arn, "Admin user credentials secret")
        export(self, "S3TablesBucketArn", tables_bucket.attr_table_bucket_arn,
               "S3 Tables target bucket")
        export(self, "ZeroETLRoleName", zero_etl_role.role_name, "IAM role DMS uses")
        export(self, "VpcId", vpc.vpc_id, "VPC for the DMS replication instance")


class MskStack(cdk.Stack):
    """A two-broker IAM-SASL MSK cluster with one topic, and a sink bucket."""

    def __init__(self, scope, construct_id, *, prefix: str, **kwargs):
        super().__init__(scope, construct_id, **kwargs)

        # The broker count is a multiple of the client subnets, one per zone.
        broker_count = 2
        topic_name = "app-events"

        vpc = _isolated_vpc(self, "MskVpc", "10.70.0.0/16", broker_count)
        sg = ec2.SecurityGroup(
            self, "MskSg", vpc=vpc,
            description="Permits Kafka traffic from inside the VPC",
            allow_all_outbound=True,
        )
        for port, label in ((9092, "Kafka plaintext"), (9094, "Kafka TLS"), (9098, "Kafka IAM")):
            sg.add_ingress_rule(ec2.Peer.ipv4(vpc.vpc_cidr_block), ec2.Port.tcp(port), label)

        cluster = msk.CfnCluster(
            self, "MskCluster",
            cluster_name=f"{prefix}-kafka",
            kafka_version="3.9.x",
            number_of_broker_nodes=broker_count,
            broker_node_group_info=msk.CfnCluster.BrokerNodeGroupInfoProperty(
                instance_type="kafka.m5.large",
                client_subnets=[s.subnet_id for s in vpc.isolated_subnets],
                security_groups=[sg.security_group_id],
                storage_info=msk.CfnCluster.StorageInfoProperty(
                    ebs_storage_info=msk.CfnCluster.EBSStorageInfoProperty(volume_size=10)),
            ),
            client_authentication=msk.CfnCluster.ClientAuthenticationProperty(
                sasl=msk.CfnCluster.SaslProperty(iam=msk.CfnCluster.IamProperty(enabled=True))),
            encryption_info=msk.CfnCluster.EncryptionInfoProperty(
                encryption_in_transit=msk.CfnCluster.EncryptionInTransitProperty(
                    client_broker="TLS", in_cluster=True)),
        )
        cluster.apply_removal_policy(RemovalPolicy.DESTROY)

        topic = msk.CfnTopic(
            self, "AppTopic",
            cluster_arn=cluster.attr_arn,
            topic_name=topic_name,
            partition_count=3,
            replication_factor=broker_count,
        )
        topic.apply_removal_policy(RemovalPolicy.DESTROY)

        sink = _secure_bucket(self, "KafkaSinkBucket")

        export(self, "ClusterArn", cluster.attr_arn, "MSK cluster ARN")
        export(self, "TopicName", topic_name, "Pre-created Kafka topic")
        export(self, "SinkBucketName", sink.bucket_name, "S3 bucket for decoded records")
        export(self, "VpcId", vpc.vpc_id, "VPC hosting the cluster")


class NeptuneStack(cdk.Stack):
    """A private Neptune cluster, its loader role and seeded graph bucket, and a bridge function.

    The bridge runs inside the cluster's VPC so callers outside it can query the graph.
    """

    def __init__(self, scope, construct_id, *, prefix: str, s3_prefix_list: str, **kwargs):
        super().__init__(scope, construct_id, **kwargs)

        vpc = _isolated_vpc(self, "NeptuneVpc", "10.80.0.0/16", 2)
        # The loader reads S3 through a gateway endpoint; the VPC has no NAT.
        vpc.add_gateway_endpoint("S3Endpoint", service=ec2.GatewayVpcEndpointAwsService.S3)

        subnet_group = neptune.CfnDBSubnetGroup(
            self, "NeptuneSubnetGroup",
            db_subnet_group_description="Subnet group for the Neptune cluster",
            subnet_ids=[s.subnet_id for s in vpc.isolated_subnets],
        )

        # The loader's first call bootstraps its role over S3 on 443 and hangs without this
        # egress, even with the gateway endpoint in place.
        sg = ec2.SecurityGroup(
            self, "NeptuneSg", vpc=vpc,
            description="Neptune cluster SG: Gremlin in, S3 out",
            allow_all_outbound=False,
        )
        sg.add_ingress_rule(ec2.Peer.ipv4(vpc.vpc_cidr_block), ec2.Port.tcp(8182),
                            "Neptune Gremlin")
        sg.add_egress_rule(ec2.Peer.prefix_list(s3_prefix_list), ec2.Port.tcp(443),
                           "Loader bootstrap to S3")

        bridge_sg = ec2.SecurityGroup(
            self, "NeptuneBridgeSg", vpc=vpc,
            description="Bridge function SG (outbound to Neptune + AWS endpoints)",
            allow_all_outbound=True,
        )
        sg.add_ingress_rule(bridge_sg, ec2.Port.tcp(8182), "Bridge function to Neptune")

        loader_bucket = _secure_bucket(self, "LoaderBucket")
        # Five users and six edges; the shortest path from alice to eve has length 3.
        s3deploy.BucketDeployment(
            self, "SeedGraph",
            destination_bucket=loader_bucket,
            destination_key_prefix="graph/",
            sources=[
                s3deploy.Source.data("vertices.csv", "\n".join([
                    "~id,~label,name:String",
                    "v1,user,alice",
                    "v2,user,bob",
                    "v3,user,carol",
                    "v4,user,diana",
                    "v5,user,eve",
                ]) + "\n"),
                s3deploy.Source.data("edges.csv", "\n".join([
                    "~id,~from,~to,~label",
                    "e1,v1,v2,knows",
                    "e2,v1,v3,knows",
                    "e3,v2,v4,knows",
                    "e4,v3,v4,knows",
                    "e5,v4,v5,knows",
                    "e6,v2,v3,knows",
                ]) + "\n"),
            ],
        )

        # Neptune runs on RDS infrastructure, so the loader role trusts rds.amazonaws.com.
        loader_role = iam.Role(
            self, "NeptuneLoaderRole",
            role_name=f"{prefix}-neptune-loader",
            assumed_by=iam.ServicePrincipal("rds.amazonaws.com"),
            description="Role Neptune assumes to read from the loader bucket.",
        )
        loader_bucket.grant_read(loader_role)

        cluster = neptune.CfnDBCluster(
            self, "NeptuneCluster",
            db_cluster_identifier=f"{prefix}-neptune",
            engine_version="1.3.0.0",
            iam_auth_enabled=True,
            db_subnet_group_name=subnet_group.ref,
            vpc_security_group_ids=[sg.security_group_id],
            deletion_protection=False,
            backup_retention_period=1,
            associated_roles=[neptune.CfnDBCluster.DBClusterRoleProperty(
                role_arn=loader_role.role_arn)],
        )
        cluster.apply_removal_policy(RemovalPolicy.DESTROY)

        instance = neptune.CfnDBInstance(
            self, "NeptuneInstance",
            db_instance_identifier=f"{prefix}-neptune-instance-1",
            db_instance_class="db.t3.medium",
            db_cluster_identifier=cluster.ref,
        )
        instance.apply_removal_policy(RemovalPolicy.DESTROY)

        # neptune-db actions are scoped by the cluster resource id, not its identifier.
        neptune_db_arn = cdk.Fn.sub(
            "arn:${AWS::Partition}:neptune-db:${AWS::Region}:${AWS::AccountId}:${ResourceId}/*",
            {"ResourceId": cluster.attr_cluster_resource_id},
        )
        bridge_role = iam.Role(
            self, "NeptuneBridgeLambdaRole",
            role_name=f"{prefix}-neptune-bridge",
            assumed_by=iam.ServicePrincipal("lambda.amazonaws.com"),
            managed_policies=[
                iam.ManagedPolicy.from_aws_managed_policy_name(
                    "service-role/AWSLambdaVPCAccessExecutionRole"),
            ],
        )
        bridge_role.add_to_policy(iam.PolicyStatement(
            actions=[
                "neptune-db:ReadDataViaQuery",
                "neptune-db:WriteDataViaQuery",
                "neptune-db:DeleteDataViaQuery",
                "neptune-db:GetEngineStatus",
                "neptune-db:GetLoaderJobStatus",
                "neptune-db:ListLoaderJobs",
                "neptune-db:StartLoaderJob",
                "neptune-db:CancelLoaderJob",
            ],
            resources=[neptune_db_arn],
        ))

        bridge_log_group = logs.LogGroup(self, "NeptuneBridgeLogGroup",
                                         retention=logs.RetentionDays.ONE_DAY,
                                         removal_policy=RemovalPolicy.DESTROY)
        bridge = lambda_.Function(
            self, "NeptuneBridgeLambda",
            function_name=f"{prefix}-neptune-bridge",
            runtime=lambda_.Runtime.PYTHON_3_12,
            handler="index.handler",
            # A first invoke in a private VPC can spend a minute provisioning its interface.
            timeout=Duration.minutes(5),
            memory_size=512,
            vpc=vpc,
            vpc_subnets=ec2.SubnetSelection(subnet_type=ec2.SubnetType.PRIVATE_ISOLATED),
            security_groups=[bridge_sg],
            role=bridge_role,
            environment={"NEPTUNE_ENDPOINT": cluster.attr_endpoint, "NEPTUNE_PORT": cluster.attr_port},
            log_group=bridge_log_group,
            code=lambda_.Code.from_asset(str(_HERE / "lambda" / "neptune-bridge")),
        )

        export(self, "NeptuneClusterId", cluster.ref, "Neptune cluster identifier")
        export(self, "NeptuneEndpoint", cluster.attr_endpoint, "Neptune writer endpoint")
        export(self, "NeptuneClusterResourceId", cluster.attr_cluster_resource_id,
               "Cluster resource id (for IAM ARN)")
        export(self, "LoaderBucketName", loader_bucket.bucket_name,
               "S3 bucket pre-seeded with vertices.csv + edges.csv")
        export(self, "LoaderRoleArn", loader_role.role_arn,
               "IAM role to pass to the loader (already associated with the cluster)")
        export(self, "BridgeLambdaName", bridge.function_name,
               "Function inside the VPC for Neptune queries")
        export(self, "VpcId", vpc.vpc_id, "VPC hosting Neptune")


def build(app: cdk.App) -> None:
    """Every stack of the estate; none references another."""
    account = app.node.try_get_context("account")
    region = app.node.try_get_context("region")
    prefix = app.node.try_get_context("prefix")
    qualifier = app.node.try_get_context("qualifier")
    s3_prefix_list = app.node.try_get_context("s3_prefix_list")
    env = cdk.Environment(account=account, region=region)

    def stack_kwargs() -> dict:
        return {"env": env,
                "synthesizer": cdk.DefaultStackSynthesizer(qualifier=qualifier)}

    AppRolesStack(app, f"{prefix}-AppRoles", prefix=prefix, **stack_kwargs())
    ConnectStack(app, f"{prefix}-Connect", prefix=prefix, **stack_kwargs())
    S3EtlStack(app, f"{prefix}-S3Etl", **stack_kwargs())
    IotStack(app, f"{prefix}-Iot", prefix=prefix, **stack_kwargs())
    EventBridgeStack(app, f"{prefix}-EventBridge", prefix=prefix, **stack_kwargs())
    EcsStack(app, f"{prefix}-Ecs", prefix=prefix, **stack_kwargs())
    KinesisStack(app, f"{prefix}-Kinesis", prefix=prefix, **stack_kwargs())
    RdsDmsStack(app, f"{prefix}-RdsDms", prefix=prefix, **stack_kwargs())
    MskStack(app, f"{prefix}-Msk", prefix=prefix, **stack_kwargs())
    NeptuneStack(app, f"{prefix}-Neptune", prefix=prefix,
                 s3_prefix_list=s3_prefix_list, **stack_kwargs())


app = cdk.App()
# The VPCs' zone lookup is answered from context, so synth makes no AWS call.
app.node.set_context(
    f"availability-zones:account={app.node.try_get_context('account')}"
    f":region={app.node.try_get_context('region')}",
    app.node.try_get_context("azs").split(","),
)
build(app)
app.synth()
