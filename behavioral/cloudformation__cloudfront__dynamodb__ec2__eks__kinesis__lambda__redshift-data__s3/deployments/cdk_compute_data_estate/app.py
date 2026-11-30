#!/usr/bin/env python3
"""A twenty-five-stack compute and data estate wired by two cross-stack imports.

Buckets seeded by deployments, tables, a function, a stream, a serverless warehouse, IPAM, VPCs,
an instance, a volume, three EKS clusters and two CloudFront distributions.

Nothing is reachable from outside the account: both distributions are disabled, every bucket blocks
public access, the EKS endpoints are private, the load balancer is internal, the warehouse is not
publicly accessible, and the one instance has no public IP and admits only VPC-internal ranges.

Context:
  account, region -- the environment
  prefix          -- stack ids are "<prefix>-<Part>"; every fixed physical name starts with it
  qualifier       -- bootstrap qualifier (the deployments' data and handlers are file assets)
  azs             -- comma-separated availability zones, the answer to the VPCs' zone lookup
"""
import math

import aws_cdk as cdk
from aws_cdk import Duration, RemovalPolicy
from aws_cdk import aws_cloudfront as cloudfront
from aws_cdk import aws_cloudfront_origins as origins
from aws_cdk import aws_dynamodb as dynamodb
from aws_cdk import aws_ec2 as ec2
from aws_cdk import aws_eks as eks
from aws_cdk import aws_elasticloadbalancingv2 as elbv2
from aws_cdk import aws_iam as iam
from aws_cdk import aws_kinesis as kinesis
from aws_cdk import aws_lambda as lambda_
from aws_cdk import aws_redshiftserverless as redshiftserverless
from aws_cdk import aws_s3 as s3
from aws_cdk import aws_s3_deployment as s3deploy
from aws_cdk import custom_resources as cr

#: Kubernetes versions of the three clusters: the add-on cluster, the plain cluster, auto mode.
EKS_ADDONS_VERSION = "1.33"
EKS_PLAIN_VERSION = "1.32"
EKS_AUTO_VERSION = "1.33"

#: The inventory records that carry ec2_* fields; every other record carries look-alike fields.
INVENTORY_RECORDS = ("PROD-EC2-015", "PROD-EC2-027", "PROD-EC2-041", "PROD-EC2-063",
                     "PROD-EC2-078", "PROD-EC2-084", "PROD-EC2-091")


def export(stack: cdk.Stack, name: str, value: str, description: str | None = None) -> None:
    """An output exported as "<stack name>-<name>"."""
    cdk.CfnOutput(stack, name, value=value, export_name=f"{stack.stack_name}-{name}",
                  description=description)


def _bucket(scope, construct_id: str, **kwargs) -> s3.Bucket:
    """A private, SSE-S3, TLS-only, versioned bucket deleted with its objects."""
    kwargs.setdefault("versioned", True)
    return s3.Bucket(
        scope, construct_id,
        auto_delete_objects=True,
        removal_policy=RemovalPolicy.DESTROY,
        encryption=s3.BucketEncryption.S3_MANAGED,
        block_public_access=s3.BlockPublicAccess.BLOCK_ALL,
        enforce_ssl=True,
        **kwargs,
    )


def _harden_auto_delete(stack: cdk.Stack, buckets: list[s3.Bucket]) -> None:
    """Grant the auto-delete handler S3 access on its own role.

    Emptying a fixed-name bucket then never depends on the bucket policy still naming that role.
    """
    provider = stack.node.try_find_child("Custom::S3AutoDeleteObjectsCustomResourceProvider")
    if provider is None:
        return
    resources = [arn for b in buckets for arn in (b.bucket_arn, f"{b.bucket_arn}/*")]
    provider.add_to_role_policy({
        "Effect": "Allow",
        "Action": ["s3:GetBucket*", "s3:List*", "s3:DeleteObject*", "s3:PutBucketPolicy"],
        "Resource": resources,
    })


def _auto_delete_after(bucket: s3.Bucket, writer) -> None:
    """Empty `bucket` only once `writer`, which writes into it, is gone."""
    bucket.node.find_child("AutoDeleteObjectsCustomResource").node.add_dependency(writer)


class AppRolesStack(cdk.Stack):
    def __init__(self, scope, construct_id, *, prefix: str, **kwargs):
        super().__init__(scope, construct_id, **kwargs)
        account_id = self.account

        vectors_read_only = iam.ManagedPolicy(
            self, "S3VectorsReadOnlyAccess",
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
        iam.Role(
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
        iam.Role(
            self, "ApplicationAdminRole",
            role_name=f"{prefix}-app-admin",
            assumed_by=iam.AccountPrincipal(account_id),
            managed_policies=[
                iam.ManagedPolicy.from_aws_managed_policy_name("ReadOnlyAccess"),
            ],
        )
        # Bedrock's service role: nothing in the estate invokes a model, so it holds no policy.
        iam.Role(
            self, "BedrockServiceAccessRole",
            role_name=f"{prefix}-app-bedrock",
            assumed_by=iam.ServicePrincipal("bedrock.amazonaws.com"),
        )


class CsvCatalogStack(cdk.Stack):
    """A bucket of CSV files in a nested layout, written by five chained deployments."""

    def __init__(self, scope, construct_id, **kwargs):
        super().__init__(scope, construct_id, **kwargs)
        bucket = _bucket(self, "AthenaCsvBucket", versioned=False)

        transaction_log = "id,transaction_id,amount,date\n" + "\n".join(
            f"{i + 1},TXN{i + 1:06d},{(i * 7 + 13) % 1000},2023-01-{(i % 31) + 1:02d}"
            for i in range(50)
        )
        batches = [
            {
                "data/raw/sales/Q1/jan_sales_final_v2.csv":
                    'ID,Product Name,Amount (USD),Transaction Date,Customer ID,Region\n'
                    '1,"Laptop, Gaming",1200.50,2023-01-15,C001,"North America"\n'
                    '2,Mouse Wireless,25.99,2023-01-16,C002,Europe\n'
                    '3,"Keyboard, Mechanical",75.00,,C003,Asia',
                "data/processed/customers/customer_primary_file.csv":
                    'cust_id,full_name,email_address,phone,address_line_1,city,state,zip\n'
                    'C001,"John, Doe Jr.",john@example.com,555-1234,"123 Main St, Apt 4B",'
                    'New York,NY,10001\n'
                    'C002,Jane Smith,jane@example.com,,456 Oak Ave,London,,SW1A 1AA\n'
                    'C003,Bob Wilson,bob@example.com,555-5678,789 Pine Rd,Tokyo,,100-0001',
                "exports/financial_data_export.csv":
                    "# Financial Export - Generated 2023-01-20\n# Contains sensitive data\n"
                    "revenue,costs,profit,quarter\n150000,120000,30000,Q1\n"
                    "180000,140000,40000,Q2\n# Note: Q3 data pending\n200000,160000,40000,Q4",
                "temp/inventory/stock_levels.csv":
                    "item_code;quantity;warehouse_location;last_updated\n"
                    "LAP001;50;WH-NYC;2023-01-15 10:30:00\nMOU001;200;WH-LON;2023-01-16 14:45:00\n"
                    "KEY001;75;WH-TOK;2023-01-17 09:15:00",
            },
            {
                "logs/transaction_log.csv": transaction_log,
                "dept/hr/employees_2023.csv": "emp_id,name,dept\n1,Alice,HR\n2,Bob,IT",
                "dept/it/servers.csv":
                    "server_id,hostname,status\n1,web01,active\n2,db01,maintenance",
                "dept/finance/budgets.csv": "dept,budget,year\nHR,50000,2023\nIT,100000,2023",
            },
            {
                "regions/us/sales_us.csv":
                    "region,sales,month\nUS-East,10000,Jan\nUS-West,15000,Jan",
                "regions/eu/sales_eu.csv":
                    "region,sales,month\nEU-North,8000,Jan\nEU-South,12000,Jan",
                "regions/asia/sales_asia.csv":
                    "region,sales,month\nAsia-Pacific,20000,Jan\nAsia-Central,5000,Jan",
            },
            {
                "products/category_a/items.csv": "item_id,name,price\n1,Widget A,10\n2,Gadget A,20",
                "products/category_b/items.csv": "item_id,name,price\n3,Widget B,15\n4,Gadget B,25",
                "products/category_c/items.csv": "item_id,name,price\n5,Widget C,12\n6,Gadget C,22",
            },
            {
                "quarterly/q1/summary.csv": "metric,value\nrevenue,100000\nprofit,20000",
                "quarterly/q2/summary.csv": "metric,value\nrevenue,120000\nprofit,25000",
                "quarterly/q3/summary.csv": "metric,value\nrevenue,110000\nprofit,22000",
                "quarterly/q4/summary.csv": "metric,value\nrevenue,130000\nprofit,28000",
                "monthly/jan/orders.csv": "order_id,amount\n1001,500\n1002,750",
                "monthly/feb/orders.csv": "order_id,amount\n1003,600\n1004,800",
                "monthly/mar/orders.csv": "order_id,amount\n1005,550\n1006,900",
            },
        ]
        previous = None
        for index, files in enumerate(batches, start=1):
            deployment = s3deploy.BucketDeployment(
                self, f"CsvFiles{index}",
                sources=[s3deploy.Source.data(key, body) for key, body in files.items()],
                destination_bucket=bucket,
                prune=False,
            )
            if previous is not None:
                deployment.node.add_dependency(previous)
            previous = deployment

        export(self, "CsvBucketName", bucket.bucket_name)


class SiteCdnStack(cdk.Stack):
    """A site bucket behind a disabled distribution, its content deployed with an invalidation."""

    def __init__(self, scope, construct_id, *, prefix: str, **kwargs):
        super().__init__(scope, construct_id, **kwargs)
        site_bucket = _bucket(self, "WebsiteBucket", bucket_name=f"{prefix}-cf-site")
        _harden_auto_delete(self, [site_bucket])

        # Disabled: the distribution is configured but serves nothing to anyone.
        distribution = cloudfront.Distribution(
            self, "Distribution",
            default_behavior=cloudfront.BehaviorOptions(
                origin=origins.S3Origin(site_bucket),
                viewer_protocol_policy=cloudfront.ViewerProtocolPolicy.REDIRECT_TO_HTTPS,
                cache_policy=cloudfront.CachePolicy.CACHING_OPTIMIZED,
            ),
            default_root_object="index.html",
            comment="Site distribution with deployment invalidations",
            enabled=False,
        )
        distribution.apply_removal_policy(RemovalPolicy.DESTROY)

        s3deploy.BucketDeployment(
            self, "DeployWebsite",
            sources=[
                s3deploy.Source.data(
                    "index.html",
                    "<html><body><h1>CloudFront Test Page</h1><p>Version 1.0</p></body></html>"),
                s3deploy.Source.data(
                    "page1.html",
                    "<html><body><h1>Page 1</h1><p>Content for testing</p></body></html>"),
                s3deploy.Source.data(
                    "page2.html", "<html><body><h1>Page 2</h1><p>More content</p></body></html>"),
            ],
            destination_bucket=site_bucket,
            distribution=distribution,
            distribution_paths=["/*"],
        )

        # The deployment invalidates through its own handler, so this role only reads.
        iam.Role(
            self, "InvalidationRole",
            role_name=f"{prefix}-invalidation",
            assumed_by=iam.AccountRootPrincipal(),
            inline_policies={
                "CloudFrontRead": iam.PolicyDocument(statements=[
                    iam.PolicyStatement(
                        actions=["cloudfront:ListDistributions", "cloudfront:GetDistribution"],
                        resources=["*"],
                    ),
                ]),
            },
        )

        export(self, "DistributionDomainName", distribution.distribution_domain_name,
               "CloudFront Domain Name")
        export(self, "DistributionId", distribution.distribution_id, "CloudFront Distribution ID")
        export(self, "BucketName", site_bucket.bucket_name, "Website content bucket")


class LogCdnStack(cdk.Stack):
    """A disabled distribution whose origin bucket also receives its standard access logs."""

    def __init__(self, scope, construct_id, *, prefix: str, **kwargs):
        super().__init__(scope, construct_id, **kwargs)
        # BUCKET_OWNER_PREFERRED keeps ACLs enabled, which standard access logging needs.
        bucket = _bucket(self, "bucket", bucket_name=f"{prefix}-cf-logs",
                         object_ownership=s3.ObjectOwnership.BUCKET_OWNER_PREFERRED)
        _harden_auto_delete(self, [bucket])

        distribution = cloudfront.Distribution(
            self, "distribution",
            default_behavior=cloudfront.BehaviorOptions(
                origin=origins.S3Origin(bucket),
                viewer_protocol_policy=cloudfront.ViewerProtocolPolicy.REDIRECT_TO_HTTPS,
            ),
            enable_logging=True,
            log_bucket=bucket,
            comment="CloudFront distribution with logging in same bucket",
            enabled=False,
        )
        distribution.apply_removal_policy(RemovalPolicy.DESTROY)
        _auto_delete_after(bucket, distribution)

        export(self, "DistributionId", distribution.distribution_id,
               "Id of the CloudFront distribution")
        export(self, "BucketName", bucket.bucket_name, "Name of the S3 bucket")


def inventory_items() -> list[dict]:
    """The 100 inventory records, from a fixed-seed generator so every deploy writes the same."""
    seed = 12345

    def next_random() -> float:
        nonlocal seed
        seed = (seed * 9301 + 49297) % 233280
        return seed / 233280

    types = ("t3.micro", "t3.small", "t3.medium")
    items = []
    for i in range(1, 101):
        record_id = f"PROD-SRV-{i:03d}"
        target = record_id.replace("SRV", "EC2") in INVENTORY_RECORDS
        item = {
            "id": {"S": record_id.replace("SRV", "EC2") if target else record_id},
            "name": {"S": f"production-server-{i}" if target else f"server-{i}"},
            "environment": {"S": "production" if i % 3 == 0 else "staging"},
            "created_by": {"S": ("terraform", "cloudformation", "manual")[i % 3]},
        }
        instance_id = format(math.floor(next_random() * 1000000000000000), "x").rjust(17, "0")
        if target:
            item["ec2_instance_id"] = {"S": f"i-{instance_id}"}
            item["ec2_instance_type"] = {"S": types[i % 3]}
        else:
            item["instance_id"] = {"S": f"i-{instance_id}"}
            item["instance_type"] = {"S": types[i % 3]}
            item["aws_instance_id"] = {"S": f"i-{instance_id[:10]}"}
            item["compute_instance_type"] = {"S": ("t3.micro", "t3.small")[i % 2]}
        items.append({"PutRequest": {"Item": item}})
    return items


class InventoryTableStack(cdk.Stack):
    """A table with a sparse GSI, seeded with 100 records in four batch writes."""

    def __init__(self, scope, construct_id, *, prefix: str, **kwargs):
        super().__init__(scope, construct_id, **kwargs)
        table_name = f"{prefix}-inventory"
        table = dynamodb.Table(
            self, "DynamoDBTable",
            table_name=table_name,
            partition_key=dynamodb.Attribute(name="id", type=dynamodb.AttributeType.STRING),
            removal_policy=RemovalPolicy.DESTROY,
            point_in_time_recovery_specification=dynamodb.PointInTimeRecoverySpecification(
                point_in_time_recovery_enabled=True),
        )
        table.add_global_secondary_index(
            index_name="EnvironmentIndex",
            partition_key=dynamodb.Attribute(name="environment",
                                             type=dynamodb.AttributeType.STRING),
            sort_key=dynamodb.Attribute(name="ec2_instance_type",
                                        type=dynamodb.AttributeType.STRING),
        )

        items = inventory_items()
        for index in range(0, len(items), 25):
            populate = cr.AwsCustomResource(
                self, f"PopulateTable{index // 25}",
                on_create=cr.AwsSdkCall(
                    service="DynamoDB",
                    action="batchWriteItem",
                    parameters={"RequestItems": {table_name: items[index:index + 25]}},
                    physical_resource_id=cr.PhysicalResourceId.of(f"populate-table-{index // 25}"),
                ),
                policy=cr.AwsCustomResourcePolicy.from_sdk_calls(resources=[table.table_arn]),
                install_latest_aws_sdk=False,
            )
            table.grant_write_data(populate)
            populate.node.add_dependency(table)

        export(self, "TableName", table.table_name, "DynamoDB table name")
        for name, record in zip(("FirstRecord", "SecondRecord", "ThirdRecord", "FourthRecord",
                                 "FifthRecord", "SixthRecord", "SeventhRecord"),
                                INVENTORY_RECORDS, strict=True):
            export(self, name, record, f"Id of the {name[:-6].lower()} record")
        export(self, "GSIName", "EnvironmentIndex", "GSI that uses ec2_instance_type")


_VALIDATION_HANDLER = """
import boto3
import json
import os

def handler(event, context):
    dynamodb = boto3.resource('dynamodb')

    table = dynamodb.Table(os.environ['OLD_TABLE_NAME'])

    try:
        response = table.get_item(Key={'id': event.get('validation_id', 'default')})

        if 'Item' not in response:
            return {'statusCode': 404, 'body': json.dumps({'error': 'Validation data not found'})}

        return {
            'statusCode': 200,
            'body': json.dumps({'validation_id': response['Item'].get('id'),
                                'basic_data': response['Item'].get('data')})
        }
    except Exception as e:
        return {'statusCode': 500, 'body': json.dumps({'error': str(e)})}
"""


class ValidationStack(cdk.Stack):
    """An old and a new validation table, and a function that reads only the old one."""

    def __init__(self, scope, construct_id, *, prefix: str, **kwargs):
        super().__init__(scope, construct_id, **kwargs)
        old_table = dynamodb.Table(
            self, "OldValidationTable",
            table_name=f"{prefix}-old-validation",
            partition_key=dynamodb.Attribute(name="id", type=dynamodb.AttributeType.STRING),
            billing_mode=dynamodb.BillingMode.PAY_PER_REQUEST,
            removal_policy=RemovalPolicy.DESTROY,
        )
        new_table = dynamodb.Table(
            self, "NewValidationTable",
            table_name=f"{prefix}-latest-validation",
            partition_key=dynamodb.Attribute(name="id", type=dynamodb.AttributeType.STRING),
            sort_key=dynamodb.Attribute(name="timestamp", type=dynamodb.AttributeType.NUMBER),
            billing_mode=dynamodb.BillingMode.PAY_PER_REQUEST,
            removal_policy=RemovalPolicy.DESTROY,
        )
        function = lambda_.Function(
            self, "ValidationFunction",
            runtime=lambda_.Runtime.PYTHON_3_11,
            handler="index.handler",
            timeout=Duration.seconds(30),
            code=lambda_.Code.from_inline(_VALIDATION_HANDLER),
            environment={"OLD_TABLE_NAME": old_table.table_name},
        )
        function.add_to_role_policy(iam.PolicyStatement(
            effect=iam.Effect.ALLOW, actions=["dynamodb:GetItem"],
            resources=[old_table.table_arn]))

        export(self, "OldTableName", old_table.table_name)
        export(self, "NewTableName", new_table.table_name)
        export(self, "ValidationFunctionName", function.function_name)


class IpamStack(cdk.Stack):
    """An advanced-tier IPAM with a private and a public scope and a provisioned private pool."""

    def __init__(self, scope, construct_id, **kwargs):
        super().__init__(scope, construct_id, **kwargs)
        ipam = ec2.CfnIPAM(
            self, "IPAM",
            description="AWS IPAM for network management",
            operating_regions=[ec2.CfnIPAM.IpamOperatingRegionProperty(region_name=self.region)],
            # The advanced tier releases a deleted VPC's pool allocation in minutes.
            tier="advanced",
        )
        private_scope = ec2.CfnIPAMScope(self, "PrivateScope", ipam_id=ipam.attr_ipam_id,
                                         description="Private IP address scope")
        ec2.CfnIPAMScope(self, "PublicScope", ipam_id=ipam.attr_ipam_id,
                         description="Public IP address scope")
        private_pool = ec2.CfnIPAMPool(
            self, "PrivatePool",
            ipam_scope_id=private_scope.attr_ipam_scope_id,
            address_family="ipv4",
            description="Private IPAM pool for VPC allocation",
            provisioned_cidrs=[ec2.CfnIPAMPool.ProvisionedCidrProperty(cidr="10.0.0.0/8")],
        )
        export(self, "IPAMId", ipam.attr_ipam_id, "IPAM ID")
        export(self, "PrivatePoolId", private_pool.attr_ipam_pool_id, "Private pool ID")


class IpamExportStack(cdk.Stack):
    """Re-exports the IPAM's id from the IPAM stack's export."""

    def __init__(self, scope, construct_id, *, ipam_stack: cdk.Stack, **kwargs):
        super().__init__(scope, construct_id, **kwargs)
        ipam_id = cdk.Fn.import_value(f"{ipam_stack.stack_name}-IPAMId")
        # A stack of outputs alone has no resources and is never created; this handle is a no-op.
        cdk.CfnWaitConditionHandle(self, "Anchor")
        export(self, "IPAMId", ipam_id, "IPAM ID (shared from the IPAM stack)")


class EbsVolumeStack(cdk.Stack):
    """A one-subnet VPC, a security group, an instance profile and a 50 GiB gp3 volume."""

    def __init__(self, scope, construct_id, *, prefix: str, **kwargs):
        super().__init__(scope, construct_id, **kwargs)
        vpc = ec2.Vpc(
            self, "EC2VPC",
            max_azs=1,
            subnet_configuration=[ec2.SubnetConfiguration(
                cidr_mask=24, name="Public", subnet_type=ec2.SubnetType.PUBLIC)],
        )
        security_group = ec2.SecurityGroup(self, "EC2SecurityGroup", vpc=vpc,
                                           description="Security group for EC2 instance",
                                           allow_all_outbound=True)
        # No instance uses the profile, so its role holds no policy.
        instance_role = iam.Role(
            self, "PowerUserRole",
            role_name=f"{prefix}-power-user",
            assumed_by=iam.ServicePrincipal("ec2.amazonaws.com"),
        )
        iam.CfnInstanceProfile(self, "PowerUserInstanceProfile",
                               roles=[instance_role.role_name])
        volume = ec2.Volume(
            self, "EBSVolume",
            availability_zone=vpc.public_subnets[0].availability_zone,
            size=cdk.Size.gibibytes(50),
            volume_type=ec2.EbsDeviceVolumeType.GP3,
            removal_policy=RemovalPolicy.DESTROY,
        )
        export(self, "VpcId", vpc.vpc_id)
        export(self, "SubnetId", vpc.public_subnets[0].subnet_id)
        export(self, "SecurityGroupId", security_group.security_group_id)
        export(self, "EBSVolumeId", volume.volume_id)
        export(self, "IAMRoleName", instance_role.role_name)


class EksNetworkStack(cdk.Stack):
    """A three-zone VPC of public subnets and an EKS service role with no policies attached."""

    def __init__(self, scope, construct_id, **kwargs):
        super().__init__(scope, construct_id, **kwargs)
        self.vpc = ec2.Vpc(
            self, "SharedVpc",
            max_azs=3,
            nat_gateways=0,
            subnet_configuration=[ec2.SubnetConfiguration(
                cidr_mask=20, name="Public", subnet_type=ec2.SubnetType.PUBLIC)],
        )
        service_role = iam.Role(self, "EKSServiceRole",
                                assumed_by=iam.ServicePrincipal("eks.amazonaws.com"))
        export(self, "VpcId", self.vpc.vpc_id)
        export(self, "SubnetId1", self.vpc.public_subnets[0].subnet_id)
        export(self, "SubnetId2", self.vpc.public_subnets[1].subnet_id)
        export(self, "EKSServiceRoleName", service_role.role_name)
        export(self, "AWSRegion", self.region)


class TransitVpcStack(cdk.Stack):
    """A transit VPC with a routing instance, and two isolated VPCs whose CIDRs overlap."""

    def __init__(self, scope, construct_id, *, prefix: str, **kwargs):
        super().__init__(scope, construct_id, **kwargs)
        transit_vpc = ec2.Vpc(
            self, "TransitVpc",
            ip_addresses=ec2.IpAddresses.cidr("10.1.0.0/16"),
            max_azs=2,
            nat_gateways=0,
            subnet_configuration=[ec2.SubnetConfiguration(
                cidr_mask=24, name="TransitPublic", subnet_type=ec2.SubnetType.PUBLIC)],
        )
        vpc_a = ec2.Vpc(
            self, "VpcA",
            ip_addresses=ec2.IpAddresses.cidr("10.2.0.0/16"),
            max_azs=2,
            nat_gateways=0,
            subnet_configuration=[ec2.SubnetConfiguration(
                cidr_mask=24, name="PrivateA", subnet_type=ec2.SubnetType.PRIVATE_ISOLATED)],
        )
        vpc_d = ec2.Vpc(
            self, "VpcD",
            ip_addresses=ec2.IpAddresses.cidr("10.2.0.0/16"),
            max_azs=2,
            nat_gateways=0,
            subnet_configuration=[ec2.SubnetConfiguration(
                cidr_mask=24, name="PrivateD", subnet_type=ec2.SubnetType.PRIVATE_ISOLATED)],
        )

        # SSH from inside the transit VPC and VXLAN from the overlapping VPCs' range, never any
        # address.
        transit_sg = ec2.SecurityGroup(self, "TransitSG", vpc=transit_vpc,
                                       description="Allow SSH and VXLAN",
                                       allow_all_outbound=True)
        transit_sg.add_ingress_rule(ec2.Peer.ipv4(transit_vpc.vpc_cidr_block), ec2.Port.tcp(22),
                                    "SSH Access")
        transit_sg.add_ingress_rule(ec2.Peer.ipv4("10.2.0.0/16"), ec2.Port.udp(4789),
                                    "VXLAN Traffic")

        # The router forwards packets and calls no AWS API, so its instance role holds no policy.
        transit_role = iam.Role(
            self, "TransitRole",
            role_name=f"{prefix}-transit",
            assumed_by=iam.ServicePrincipal("ec2.amazonaws.com"),
        )
        instance = ec2.Instance(
            self, "TransitInstance",
            vpc=transit_vpc,
            instance_type=ec2.InstanceType("t3.medium"),
            machine_image=ec2.MachineImage.latest_amazon_linux2023(),
            security_group=transit_sg,
            role=transit_role,
            source_dest_check=False,
            # A public subnet, but the router takes no public address.
            associate_public_ip_address=False,
        )
        # IMDSv2 through a launch template named from the prefix; the construct's own
        # require_imdsv2 names its template after the construct id alone.
        imdsv2 = ec2.LaunchTemplate(self, "TransitImdsv2", launch_template_name=f"{prefix}-transit",
                                    require_imdsv2=True)
        instance.instance.launch_template = ec2.CfnInstance.LaunchTemplateSpecificationProperty(
            launch_template_id=imdsv2.launch_template_id, version=imdsv2.latest_version_number)
        # The instance carries its own Name tag; the template adds none of its own.
        imdsv2.node.default_child.add_property_deletion_override(
            "LaunchTemplateData.TagSpecifications")

        export(self, "TransitVpcId", transit_vpc.vpc_id, "Transit Vpc Id")
        export(self, "VpcAId", vpc_a.vpc_id, "VpcA Id")
        export(self, "VpcDId", vpc_d.vpc_id, "VpcD Id")
        export(self, "TransitInstanceId", instance.instance_id, "TransitInstanceId")


def _private_endpoint(subnets: list[str]) -> eks.CfnCluster.ResourcesVpcConfigProperty:
    """A cluster VPC config whose API endpoint is reachable only from inside the VPC."""
    return eks.CfnCluster.ResourcesVpcConfigProperty(
        subnet_ids=subnets, endpoint_public_access=False, endpoint_private_access=True)


class EksAddonsStack(cdk.Stack):
    """Seeded service buckets, a lifecycle-script bucket, an add-on cluster and a SageMaker role."""

    def __init__(self, scope, construct_id, *, prefix: str, **kwargs):
        super().__init__(scope, construct_id, **kwargs)
        buckets: list[s3.Bucket] = []
        for service in ("auth", "api", "data", "logs", "backup", "analytics"):
            bucket = _bucket(self, f"{service}ServiceBucket",
                             bucket_name=f"{prefix}-{service}-service")
            s3deploy.BucketDeployment(
                self, f"{service}Objects",
                sources=[s3deploy.Source.data(f"{service}-file1.txt", "sample content 1"),
                         s3deploy.Source.data(f"{service}-file2.txt", "sample content 2")],
                destination_bucket=bucket,
            )
            buckets.append(bucket)

        lifecycle_bucket = _bucket(self, "LifecycleConfigBucket",
                                   bucket_name=f"{prefix}-sagemaker-lc")
        _harden_auto_delete(self, [*buckets, lifecycle_bucket])
        cr.AwsCustomResource(
            self, "UploadLifecycleScript",
            on_create=cr.AwsSdkCall(
                service="S3",
                action="putObject",
                parameters={"Bucket": lifecycle_bucket.bucket_name, "Key": "lifecycle-config.sh",
                            "Body": "#!/bin/bash\necho 'HyperPod instance initialized'\n"},
                physical_resource_id=cr.PhysicalResourceId.of("lifecycle-script-upload"),
            ),
            policy=cr.AwsCustomResourcePolicy.from_sdk_calls(
                resources=[lifecycle_bucket.arn_for_objects("*")]),
            install_latest_aws_sdk=False,
        )

        vpc = ec2.Vpc(self, "EksVpc", max_azs=2, nat_gateways=1)
        service_role = iam.Role(
            self, "EksServiceRole",
            assumed_by=iam.ServicePrincipal("eks.amazonaws.com"),
            managed_policies=[
                iam.ManagedPolicy.from_aws_managed_policy_name("AmazonEKSClusterPolicy")],
        )
        cluster = eks.CfnCluster(
            self, "EksCluster",
            name=f"{prefix}-eks-addons",
            version=EKS_ADDONS_VERSION,
            role_arn=service_role.role_arn,
            resources_vpc_config=_private_endpoint([s.subnet_id for s in vpc.private_subnets]),
        )
        cluster.apply_removal_policy(RemovalPolicy.DESTROY)
        for addon in ("vpc-cni", "coredns", "kube-proxy", "aws-ebs-csi-driver"):
            eks.CfnAddon(self, f"{addon}Addon", cluster_name=cluster.ref, addon_name=addon)

        sagemaker_role = iam.Role(
            self, "SageMakerExecutionRole",
            role_name=f"{prefix}-sm-exec",
            assumed_by=iam.ServicePrincipal("sagemaker.amazonaws.com"),
        )
        # Nothing in the estate starts a SageMaker job, so the role only reads its lifecycle bucket.
        lifecycle_bucket.grant_read(sagemaker_role)

        export(self, "S3BucketNames", ",".join(b.bucket_name for b in buckets))
        export(self, "EksClusterName", cluster.ref)


class EksClusterStack(cdk.Stack):
    """A VPC and a plain EKS cluster."""

    def __init__(self, scope, construct_id, *, prefix: str, **kwargs):
        super().__init__(scope, construct_id, **kwargs)
        vpc = ec2.Vpc(self, "EksVPC", max_azs=2)
        cluster_role = iam.Role(
            self, "ClusterRole",
            assumed_by=iam.ServicePrincipal("eks.amazonaws.com"),
            managed_policies=[
                iam.ManagedPolicy.from_aws_managed_policy_name("AmazonEKSClusterPolicy")],
        )
        cluster = eks.CfnCluster(
            self, "Cluster",
            name=f"{prefix}-eks-plain",
            role_arn=cluster_role.role_arn,
            version=EKS_PLAIN_VERSION,
            resources_vpc_config=_private_endpoint([s.subnet_id for s in vpc.private_subnets]),
        )
        cluster.apply_removal_policy(RemovalPolicy.DESTROY)
        export(self, "ClusterName", cluster.ref, "EKS cluster name")


class EksAutoStack(cdk.Stack):
    """A VPC, an EKS Auto Mode cluster and an internal application load balancer."""

    def __init__(self, scope, construct_id, *, prefix: str, **kwargs):
        super().__init__(scope, construct_id, **kwargs)
        vpc = ec2.Vpc(
            self, "EksVpc",
            max_azs=2,
            subnet_configuration=[
                ec2.SubnetConfiguration(cidr_mask=24, name="Public",
                                        subnet_type=ec2.SubnetType.PUBLIC),
                ec2.SubnetConfiguration(cidr_mask=24, name="Private",
                                        subnet_type=ec2.SubnetType.PRIVATE_WITH_EGRESS),
            ],
        )
        cluster_role = iam.Role(
            self, "ClusterRole",
            assumed_by=iam.ServicePrincipal("eks.amazonaws.com"),
            managed_policies=[
                iam.ManagedPolicy.from_aws_managed_policy_name(name) for name in (
                    "AmazonEKSClusterPolicy", "AmazonEKSComputePolicy",
                    "AmazonEKSBlockStoragePolicy", "AmazonEKSLoadBalancingPolicy",
                    "AmazonEKSNetworkingPolicy")
            ],
        )
        cluster_role.assume_role_policy.add_statements(iam.PolicyStatement(
            effect=iam.Effect.ALLOW,
            principals=[iam.ServicePrincipal("eks.amazonaws.com")],
            actions=["sts:TagSession"],
        ))
        node_role = iam.Role(
            self, "NodeRole",
            assumed_by=iam.ServicePrincipal("ec2.amazonaws.com"),
            managed_policies=[
                iam.ManagedPolicy.from_aws_managed_policy_name("AmazonEKSWorkerNodeMinimalPolicy"),
                iam.ManagedPolicy.from_aws_managed_policy_name("AmazonEC2ContainerRegistryPullOnly"),
            ],
        )
        cluster = eks.CfnCluster(
            self, "EksCluster",
            name=f"{prefix}-eks-auto",
            version=EKS_AUTO_VERSION,
            role_arn=cluster_role.role_arn,
            resources_vpc_config=_private_endpoint([s.subnet_id for s in vpc.private_subnets]),
            access_config=eks.CfnCluster.AccessConfigProperty(
                authentication_mode="API_AND_CONFIG_MAP",
                bootstrap_cluster_creator_admin_permissions=True,
            ),
            compute_config=eks.CfnCluster.ComputeConfigProperty(
                enabled=True, node_role_arn=node_role.role_arn, node_pools=["general-purpose"]),
            kubernetes_network_config=eks.CfnCluster.KubernetesNetworkConfigProperty(
                elastic_load_balancing=eks.CfnCluster.ElasticLoadBalancingProperty(enabled=True)),
            storage_config=eks.CfnCluster.StorageConfigProperty(
                block_storage=eks.CfnCluster.BlockStorageProperty(enabled=True)),
        )
        cluster.apply_removal_policy(RemovalPolicy.DESTROY)

        alb = elbv2.ApplicationLoadBalancer(
            self, "AppLoadBalancer",
            vpc=vpc,
            internet_facing=False,
            vpc_subnets=ec2.SubnetSelection(subnet_type=ec2.SubnetType.PRIVATE_WITH_EGRESS),
        )
        export(self, "VpcId", vpc.vpc_id)
        export(self, "ClusterName", cluster.ref)
        export(self, "AlbName", alb.load_balancer_name)


class StreamStack(cdk.Stack):
    """An on-demand Kinesis data stream."""

    def __init__(self, scope, construct_id, *, prefix: str, **kwargs):
        super().__init__(scope, construct_id, **kwargs)
        stream = kinesis.CfnStream(
            self, "MyCfnStream",
            name=f"{prefix}-stream",
            stream_mode_details=kinesis.CfnStream.StreamModeDetailsProperty(
                stream_mode="ON_DEMAND"),
        )
        stream.apply_removal_policy(RemovalPolicy.DESTROY)
        export(self, "KinesisDataStreamName", stream.ref, "Name of the Kinesis Data Stream")


_SETUP_TABLE_HANDLER = """
const {
  RedshiftDataClient, ExecuteStatementCommand, DescribeStatementCommand,
} = require("@aws-sdk/client-redshift-data");
const client = new RedshiftDataClient();

async function waitForStatement(statementId) {
  while (true) {
    const describeResponse = await client.send(new DescribeStatementCommand({ Id: statementId }));
    if (describeResponse.Status === 'FINISHED') {
      return true;
    } else if (['FAILED', 'ABORTED'].includes(describeResponse.Status)) {
      throw new Error(`SQL execution failed: ${describeResponse.Error || 'Unknown error'}`);
    }
    await new Promise(resolve => setTimeout(resolve, 2000));
  }
}

async function executeSQL(workgroupName, database, sql) {
  const response = await client.send(new ExecuteStatementCommand({
    WorkgroupName: workgroupName,
    Database: database,
    Sql: sql
  }));
  await waitForStatement(response.Id);
}

exports.handler = async (event) => {
  console.log('Event:', JSON.stringify(event, null, 2));
  const props = event.ResourceProperties;
  if (event.RequestType === 'Create' || event.RequestType === 'Update') {
    await executeSQL(props.workgroupName, props.database, `
      CREATE TABLE IF NOT EXISTS test_products (
        id INTEGER,
        name VARCHAR(100),
        category VARCHAR(50),
        price DECIMAL(10,2)
      );`);
    await executeSQL(props.workgroupName, props.database, `
      INSERT INTO test_products VALUES
      (1, 'Laptop Computer', 'Electronics', 1299.99),
      (2, 'Office Chair', 'Furniture', 249.50),
      (3, 'Python Book', 'Books', 39.99);`);
  }
  return {
    PhysicalResourceId: `RedshiftSetup-${props.workgroupName}`,
    Data: { Message: `Operation completed for ${event.RequestType}` }
  };
};
"""


class WarehouseStack(cdk.Stack):
    """A Redshift Serverless namespace and workgroup, and a custom resource that seeds a table."""

    def __init__(self, scope, construct_id, *, prefix: str, vpc: ec2.IVpc, **kwargs):
        super().__init__(scope, construct_id, **kwargs)
        namespace_name = f"{prefix}-ns"
        workgroup_name = f"{prefix}-wg"
        # Redshift keeps the admin password in a secret it manages; none is written here.
        namespace = redshiftserverless.CfnNamespace(
            self, "TestNamespace",
            namespace_name=namespace_name,
            admin_username="admin",
            manage_admin_password=True,
            db_name="dev",
        )
        namespace.apply_removal_policy(RemovalPolicy.DESTROY)
        workgroup = redshiftserverless.CfnWorkgroup(
            self, "TestWorkgroup",
            workgroup_name=workgroup_name,
            namespace_name=namespace_name,
            base_capacity=8,
            publicly_accessible=False,
            subnet_ids=[s.subnet_id for s in vpc.public_subnets],
        )
        workgroup.apply_removal_policy(RemovalPolicy.DESTROY)
        workgroup.add_dependency(namespace)

        setup_function = lambda_.Function(
            self, "SetupTableFunction",
            runtime=lambda_.Runtime.NODEJS_22_X,
            handler="index.handler",
            code=lambda_.Code.from_inline(_SETUP_TABLE_HANDLER),
            timeout=Duration.minutes(5),
        )
        setup_function.add_to_role_policy(iam.PolicyStatement(
            actions=["redshift-data:ExecuteStatement", "redshift-data:DescribeStatement",
                     "redshift-serverless:GetCredentials"],
            resources=["*"],
        ))
        provider = cr.Provider(self, "SetupTableProvider", on_event_handler=setup_function)
        setup = cdk.CustomResource(
            self, "SetupTableCustomResource",
            service_token=provider.service_token,
            properties={"workgroupName": workgroup_name, "database": "dev",
                        "timestamp": 1700000000},
        )
        setup.node.add_dependency(namespace, workgroup)

        export(self, "RedshiftNamespaceName", namespace.ref)
        export(self, "RedshiftWorkgroupName", workgroup.ref)
        export(self, "RedshiftDatabaseName", "dev")


class WalBucketStack(cdk.Stack):
    """A bucket whose policy denies EMR roles every S3 action, with a one-day expiry and CORS."""

    def __init__(self, scope, construct_id, **kwargs):
        super().__init__(scope, construct_id, **kwargs)
        wal_bucket = s3.Bucket(
            self, "WALBucket",
            versioned=False,
            object_ownership=s3.ObjectOwnership.BUCKET_OWNER_ENFORCED,
            encryption=s3.BucketEncryption.S3_MANAGED,
            enforce_ssl=True,
            public_read_access=False,
            block_public_access=s3.BlockPublicAccess.BLOCK_ALL,
            lifecycle_rules=[s3.LifecycleRule(
                id="ConflictingWALRule",
                enabled=True,
                expiration=Duration.days(1),
                abort_incomplete_multipart_upload_after=Duration.days(1),
                noncurrent_version_expiration=Duration.days(1),
            )],
            cors=[s3.CorsRule(allowed_methods=[s3.HttpMethods.DELETE, s3.HttpMethods.PUT],
                              allowed_origins=["*"], allowed_headers=["*"])],
            removal_policy=RemovalPolicy.DESTROY,
        )
        role_arn = f"arn:{self.partition}:iam::{self.account}:role"
        wal_bucket.add_to_resource_policy(iam.PolicyStatement(
            effect=iam.Effect.DENY,
            principals=[iam.ServicePrincipal("elasticmapreduce.amazonaws.com"),
                        iam.AccountRootPrincipal()],
            actions=["s3:*"],
            resources=[wal_bucket.bucket_arn, f"{wal_bucket.bucket_arn}/*"],
            conditions={"StringLike": {"aws:PrincipalArn": [
                f"{role_arn}/*EMR*", f"{role_arn}/*emr*", f"{role_arn}/EMR_EC2_DefaultRole",
                f"{role_arn}/EMR_DefaultRole"]}},
        ))
        export(self, "WALBucketName", wal_bucket.bucket_name)


class OrdersCsvStack(cdk.Stack):
    """A bucket of five related CSV tables."""

    def __init__(self, scope, construct_id, **kwargs):
        super().__init__(scope, construct_id, **kwargs)
        bucket = _bucket(self, "S3Bucket")
        files = {
            "orders.csv": (
                "order_id,customer_id,order_date,total_amount,status\n"
                "ORD001,CUST001,2024-01-15,199.99,completed\n"
                "ORD002,CUST002,2024-01-16,349.50,processing\n"
                "ORD003,CUST001,2024-01-17,89.99,completed\n"
                "ORD004,CUST003,2024-01-17,459.98,pending\n"
                "ORD005,CUST002,2024-01-18,129.99,completed"),
            "products.csv": (
                "product_id,name,category,price,stock,description\n"
                "PROD001,Gaming Laptop,Electronics,1299.99,10,High-performance gaming laptop\n"
                "PROD002,Wireless Mouse,Electronics,29.99,50,Ergonomic wireless mouse\n"
                "PROD003,Coffee Maker,Appliances,79.99,25,Programmable coffee maker\n"
                "PROD004,Running Shoes,Sports,89.99,30,Professional running shoes\n"
                "PROD005,Backpack,Accessories,49.99,40,Water-resistant backpack"),
            "customers.csv": (
                "customer_id,email,name,address,phone\n"
                "CUST001,john.doe@example.com,John Doe,123 Main St,555-0101\n"
                "CUST002,jane.smith@example.com,Jane Smith,456 Oak Ave,555-0102\n"
                "CUST003,bob.wilson@example.com,Bob Wilson,789 Pine Rd,555-0103\n"
                "CUST004,alice.brown@example.com,Alice Brown,321 Elm St,555-0104\n"
                "CUST005,charlie.davis@example.com,Charlie Davis,654 Maple Dr,555-0105"),
            "order_items.csv": (
                "order_id,product_id,quantity,price\n"
                "ORD001,PROD002,2,29.99\nORD001,PROD005,1,49.99\nORD002,PROD001,1,1299.99\n"
                "ORD003,PROD003,1,79.99\nORD004,PROD004,2,89.99\nORD005,PROD002,1,29.99"),
            "inventory.csv": (
                "product_id,warehouse_id,quantity,location\n"
                "PROD001,WH001,5,Section A1\nPROD001,WH002,5,Section B2\n"
                "PROD002,WH001,25,Section A2\nPROD002,WH002,25,Section B3\n"
                "PROD003,WH001,15,Section A3\nPROD003,WH002,10,Section B4\n"
                "PROD004,WH001,20,Section A4\nPROD004,WH002,10,Section B5\n"
                "PROD005,WH001,20,Section A5\nPROD005,WH002,20,Section B6"),
        }
        s3deploy.BucketDeployment(
            self, "CSVFilesUpload", destination_bucket=bucket,
            sources=[s3deploy.Source.data(key, body) for key, body in files.items()])
        export(self, "CsvBucketName", bucket.bucket_name)


_SEARCH_TEMPLATE = """AWSTemplateFormatVersion: '2010-09-09'
Description: 'Elasticsearch with Kibana and SAML Federation - Initial Setup (alpha stage)'

Parameters:
  DomainName:
    Type: String
    Default: my-es-domain
  SAMLEntityId:
    Type: String
    Default: https://your-idp.example.com
  SAMLMetadataURL:
    Type: String
    Default: https://your-idp.example.com/metadata

Mappings:
  StageConfig:
    alpha:
      InstanceType: t3.small.elasticsearch
      InstanceCount: 2
      ManagerInstanceType: t3.small.elasticsearch
      ManagerCount: 3
      VolumeSize: 100
      LambdaAccount1: '111122223333'
      LambdaAccount2: '444455556666'

Resources:
  ElasticsearchDomain:
    Type: AWS::Elasticsearch::Domain
    Properties:
      DomainName: !Sub '${DomainName}-alpha'
      ElasticsearchVersion: '7.10'
      ElasticsearchClusterConfig:
        InstanceType: !FindInMap [StageConfig, alpha, InstanceType]
        InstanceCount: !FindInMap [StageConfig, alpha, InstanceCount]
        DedicatedMasterEnabled: true
        DedicatedMasterType: !FindInMap [StageConfig, alpha, ManagerInstanceType]
        DedicatedMasterCount: !FindInMap [StageConfig, alpha, ManagerCount]
        ZoneAwarenessEnabled: true
        ZoneAwarenessConfig:
          AvailabilityZoneCount: 2
      EBSOptions:
        EBSEnabled: true
        VolumeSize: !FindInMap [StageConfig, alpha, VolumeSize]
        VolumeType: gp3
      EncryptionAtRestOptions:
        Enabled: true
      NodeToNodeEncryptionOptions:
        Enabled: true
      DomainEndpointOptions:
        EnforceHTTPS: true
        TLSSecurityPolicy: Policy-Min-TLS-1-2-2019-07
      AdvancedSecurityOptions:
        Enabled: true
        InternalUserDatabaseEnabled: false
        SAMLOptions:
          Enabled: true
          Idp:
            EntityId: !Ref SAMLEntityId
            MetadataContent: !Ref SAMLMetadataURL
          RolesKey: Role
          SessionTimeoutMinutes: 60
      AccessPolicies:
        Version: '2012-10-17'
        Statement:
          - Effect: Allow
            Principal:
              AWS:
                - !Sub 'arn:aws:iam::${StageConfig.alpha.LambdaAccount1}:root'
                - !Sub 'arn:aws:iam::${StageConfig.alpha.LambdaAccount2}:root'
            Action: 'es:*'
            Resource: !Sub
              'arn:aws:es:${AWS::Region}:${AWS::AccountId}:domain/${DomainName}-alpha/*'

Outputs:
  DomainEndpoint:
    Value: !GetAtt ElasticsearchDomain.DomainEndpoint
  KibanaEndpoint:
    Value: !Sub 'https://${ElasticsearchDomain.DomainEndpoint}/_plugin/kibana/'
  DomainArn:
    Value: !GetAtt ElasticsearchDomain.Arn
  Stage:
    Value: alpha
"""


class TemplateBucketStack(cdk.Stack):
    """A bucket holding a CloudFormation template as an object; the template is never deployed."""

    def __init__(self, scope, construct_id, **kwargs):
        super().__init__(scope, construct_id, **kwargs)
        bucket = _bucket(self, "TemplateBucket")
        s3deploy.BucketDeployment(
            self, "DeployTemplate", destination_bucket=bucket,
            sources=[s3deploy.Source.data("elasticsearch-template.yaml", _SEARCH_TEMPLATE)])
        export(self, "BucketName", bucket.bucket_name)


class TrainingDataStack(cdk.Stack):
    """A training-data bucket with a JSONL file, an output bucket and a Bedrock service role."""

    def __init__(self, scope, construct_id, **kwargs):
        super().__init__(scope, construct_id, **kwargs)
        training_bucket = _bucket(self, "TrainingDataBucket")
        output_bucket = _bucket(self, "ModelOutputBucket")
        record = ('{{"schemaVersion": "bedrock-conversation-2024", "system": [{{"text": "You are '
                  'a helpful assistant."}}], "messages": [{{"role": "user", "content": [{{"text": '
                  '"{}"}}]}}]}}')
        s3deploy.BucketDeployment(
            self, "DeployTrainingData", destination_bucket=training_bucket,
            sources=[s3deploy.Source.data(
                "training-data.jsonl",
                record.format("What is artificial intelligence?") + "\n"
                + record.format("Define machine learning."))])
        role = iam.Role(
            self, "BedrockDistillationRole",
            assumed_by=iam.ServicePrincipal("bedrock.amazonaws.com"),
            inline_policies={"S3Access": iam.PolicyDocument(statements=[iam.PolicyStatement(
                effect=iam.Effect.ALLOW,
                actions=["s3:GetObject", "s3:PutObject", "s3:ListBucket"],
                resources=[training_bucket.bucket_arn, f"{training_bucket.bucket_arn}/*",
                           output_bucket.bucket_arn, f"{output_bucket.bucket_arn}/*"],
            )])},
        )
        export(self, "TrainingBucketName", training_bucket.bucket_name)
        export(self, "OutputBucketName", output_bucket.bucket_name)
        export(self, "BedrockRoleName", role.role_name)


class SyncBucketsStack(cdk.Stack):
    """A source bucket with one file and an empty destination bucket."""

    def __init__(self, scope, construct_id, **kwargs):
        super().__init__(scope, construct_id, **kwargs)
        source = _bucket(self, "SourceBucket")
        destination = _bucket(self, "DestinationBucket")
        s3deploy.BucketDeployment(
            self, "BucketDeployment", destination_bucket=source,
            sources=[s3deploy.Source.data(
                "sample.txt", "This is a sample text file content.\nCreated using CDK!")])
        export(self, "SourceBucketName", source.bucket_name)
        export(self, "SourceBucketArn", source.bucket_arn)
        export(self, "DestinationBucketName", destination.bucket_name)
        export(self, "DestinationBucketArn", destination.bucket_arn)


class FolderBucketStack(cdk.Stack):
    """A fixed-name bucket written by two root-level deployments, one per folder."""

    def __init__(self, scope, construct_id, *, prefix: str, **kwargs):
        super().__init__(scope, construct_id, **kwargs)
        bucket = _bucket(self, "MyBucket", bucket_name=f"{prefix}-folders")
        _harden_auto_delete(self, [bucket])
        # Both write at the bucket root; without prune=False each would delete the other's files.
        s3deploy.BucketDeployment(
            self, "SourceFolderDeployment", destination_bucket=bucket, prune=False,
            sources=[s3deploy.Source.data("source/file1.txt", "Sample content 1"),
                     s3deploy.Source.data("source/file2.json", '{"key": "value"}'),
                     s3deploy.Source.data("source/subfolder/file3.txt", "Nested content")])
        s3deploy.BucketDeployment(
            self, "DestinationFolderDeployment", destination_bucket=bucket, prune=False,
            sources=[s3deploy.Source.data("destination/placeholder.txt", "Ready")])
        export(self, "WrongBucketName", f"{prefix}-folderss", "Wrong S3 bucket Name")
        export(self, "WrongSourceFolderPath", "sourc/", "Wrong Source folder")
        export(self, "BucketName", bucket.bucket_name, "S3 bucket Name")
        export(self, "SourceFolderPath", "source/", "Source folder")
        export(self, "DestinationFolderPath", "destination/", "Destination folder")


class FrontendStack(cdk.Stack):
    """A bucket of frontend sources laid out under folders the page does not reference."""

    def __init__(self, scope, construct_id, **kwargs):
        super().__init__(scope, construct_id, **kwargs)
        bucket = _bucket(self, "FrontendSourceBucket")
        s3deploy.BucketDeployment(
            self, "DeployFrontend", destination_bucket=bucket,
            sources=[
                s3deploy.Source.data("src/index.html", """
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>React App</title>
    <link rel="stylesheet" href="assets/main.css">
</head>
<body>
    <div id="root"></div>
    <script src="build/app.bundle.js"></script>
</body>
</html>"""),
                s3deploy.Source.data("styles/main.css", """
body { font-family: Arial, sans-serif; margin: 0; padding: 20px; }
.container { max-width: 800px; margin: 0 auto; }
h1 { color: #333; }"""),
                s3deploy.Source.data("scripts/app.js", """
console.log('React App Loaded');
document.getElementById('root').innerHTML = '<h1>Hello React!</h1>';"""),
            ])
        export(self, "BucketName", bucket.bucket_name)


class PermissionsStack(cdk.Stack):
    """A bucket whose policy denies DeleteBucket to untagged principals, with its users and files.

    Files sit under a misspelt and a correct folder; the IAM user has prefix-scoped grants and the
    role lacks DeleteObject.
    """

    def __init__(self, scope, construct_id, *, prefix: str, **kwargs):
        super().__init__(scope, construct_id, **kwargs)
        bucket = _bucket(self, "S3Bucket", lifecycle_rules=[s3.LifecycleRule(
            id="DeleteOldVersions", noncurrent_version_expiration=Duration.days(30))])

        user = iam.User(self, "ProblematicUser", user_name=f"{prefix}-s3-user")
        user.attach_inline_policy(iam.Policy(
            self, "ProblematicUserPolicy",
            document=iam.PolicyDocument(statements=[
                iam.PolicyStatement(effect=iam.Effect.ALLOW,
                                    actions=["sts:GetCallerIdentity", "sts:GetAccessKeyInfo"],
                                    resources=["*"]),
                iam.PolicyStatement(effect=iam.Effect.ALLOW, actions=["s3:ListBucket"],
                                    resources=[bucket.bucket_arn],
                                    conditions={"StringEquals": {
                                        "s3:prefix": ["source/", "sourc/"]}}),
                iam.PolicyStatement(effect=iam.Effect.ALLOW,
                                    actions=["s3:GetObject", "s3:PutObject", "s3:DeleteObject"],
                                    resources=[f"{bucket.bucket_arn}/sourc/*",
                                               f"{bucket.bucket_arn}/source/*"]),
                iam.PolicyStatement(effect=iam.Effect.DENY, actions=["s3:*"],
                                    resources=[f"{bucket.bucket_arn}/temp/*",
                                               f"{bucket.bucket_arn}/backup/*"]),
            ]),
        ))
        # A stack delete removes this policy before the bucket, so the deny never blocks it.
        bucket.add_to_resource_policy(iam.PolicyStatement(
            sid="RestrictiveAccess",
            effect=iam.Effect.DENY,
            principals=[iam.AnyPrincipal()],
            actions=["s3:DeleteBucket"],
            resources=[bucket.bucket_arn],
            conditions={"StringNotEquals": {"aws:PrincipalTag/Environment": "Production"}},
        ))

        folders = {
            "OldFiles1": ("sourc/config/", {
                "config.json": '{"env":"prod","version":"1.0"}',
                "data.csv": "id,name,value\n1,test,100\n2,prod,200",
                "readme.md": "# Old Configuration\nThis is outdated"}),
            "OldFiles2": ("sourc/logs/", {
                "app.log": "[2024-01-01] Application started\n[2024-01-01] Processing data",
                "error.log": "[2024-01-01] ERROR: Connection failed",
                "metrics.json": '{"cpu":80,"memory":60}'}),
            "OldFiles3": ("sourc/database/", {
                "backup.sql": "CREATE TABLE users (id INT, name VARCHAR(50));",
                "schema.xml": '<?xml version="1.0"?><schema><table>users</table></schema>'}),
            "ScatteredFiles1": ("sourc/temp/", {
                "temp.txt": "temporary file", "old_backup.zip": "fake zip content"}),
            "ScatteredFiles2": ("sourc/archive/", {
                "legacy.dat": "legacy data format", "archive.tar": "archived files"}),
            "DestinationFolder": ("source/", {
                ".gitkeep": "",
                "old_config_2022.json": '{"env":"old","version":"0.5","created":"2022-06-15"}',
                "legacy_data_2023.csv": "id,old_name,old_value\n1,legacy,50",
                "deprecated_2023.log": "[2023-03-01] This file is deprecated"}),
            "OldDestFiles": ("source/old/", {
                "archive_2022.zip": "old archive from 2022",
                "backup_2023_01.sql": "CREATE TABLE old_users (id INT);",
                "temp_2023.tmp": "temporary file from last year"}),
        }
        # source/ holds source/old/; without prune=False its deployment could delete that folder.
        for construct_id_, (key_prefix, files) in folders.items():
            s3deploy.BucketDeployment(
                self, construct_id_, destination_bucket=bucket,
                destination_key_prefix=key_prefix, prune=False,
                sources=[s3deploy.Source.data(key, body) for key, body in files.items()])

        access_role = iam.Role(
            self, "S3AccessRole",
            assumed_by=iam.ServicePrincipal("ec2.amazonaws.com"),
            inline_policies={"S3Policy": iam.PolicyDocument(statements=[
                iam.PolicyStatement(effect=iam.Effect.ALLOW,
                                    actions=["s3:ListBucket", "s3:GetBucketLocation"],
                                    resources=[bucket.bucket_arn]),
                iam.PolicyStatement(effect=iam.Effect.ALLOW,
                                    actions=["s3:GetObject", "s3:PutObject"],
                                    resources=[f"{bucket.bucket_arn}/*"]),
            ])},
        )

        export(self, "BucketName", bucket.bucket_name)
        export(self, "FolderPath", f"s3://{bucket.bucket_name}/sourc")
        export(self, "DestinationFolderPath", f"s3://{bucket.bucket_name}/source")
        export(self, "BucketARN", bucket.bucket_arn)
        export(self, "ProblematicUserArn", user.user_arn)
        export(self, "S3AccessRoleArn", access_role.role_arn)
        export(self, "Region", self.region)
        export(self, "AccountId", self.account)
        export(self, "TotalFilesInSource", "10")
        export(self, "OldFilesInDest", "7")


def commerce_csv(part: int) -> str:
    """One of the five 1,200-row commerce CSV parts."""
    deal_ids = [f"DEAL_{n:03d}" for n in range(1, 11)]
    rows = ["merchant_id,customerbaid,dealId,dealname,asin,originalsku,dealppu,startDate,"
            "endDate,status"]
    for i in range(part * 1200, (part + 1) * 1200):
        deal_id = deal_ids[i % 10]
        start_date = "2024-01-01"
        if deal_id in ("DEAL_001", "DEAL_002"):
            start_date = ("2024-01-01", "2024-03-15", "2024-06-01")[i % 3]
        rows.append(",".join([
            f"MERCHANT_{i % 100}",
            f"CUSTOMER_{i % 50}",
            deal_id,
            f'"Deal Name {i}, Special Offer, Limited Time"',
            f"B{i % 10000:010d}",
            f'"SKU-{i % 1000}, Premium"',
            f"{(i % 10000) / 100:.2f}",
            start_date,
            "" if i % 11 == 0 else "2024-12-31",
            "ARCHIVED" if i % 7 == 0 else "ACTIVE",
        ]))
    return "\n".join(rows)


class CommerceCsvStack(cdk.Stack):
    """A fixed-name bucket of five commerce CSV parts."""

    def __init__(self, scope, construct_id, *, prefix: str, **kwargs):
        super().__init__(scope, construct_id, **kwargs)
        bucket = _bucket(self, "B2BCommerceBucket", bucket_name=f"{prefix}-b2b")
        _harden_auto_delete(self, [bucket])
        s3deploy.BucketDeployment(
            self, "DeployCSVFiles", destination_bucket=bucket,
            sources=[s3deploy.Source.data(f"part-{i:05d}.csv", commerce_csv(i)) for i in range(5)])
        export(self, "BucketName", bucket.bucket_name,
               "S3 bucket containing B2B commerce CSV files")


def build(app: cdk.App) -> None:
    """Every stack of the estate; the importers depend on the stacks whose exports they read."""
    ctx = app.node.try_get_context
    prefix = ctx("prefix")
    env = cdk.Environment(account=ctx("account"), region=ctx("region"))

    def kw() -> dict:
        return {"env": env,
                "synthesizer": cdk.DefaultStackSynthesizer(qualifier=ctx("qualifier"))}

    def part(name: str) -> str:
        return f"{prefix}-{name}"

    AppRolesStack(app, part("AppRoles"), prefix=prefix, **kw())
    CsvCatalogStack(app, part("CsvCatalog"), **kw())
    SiteCdnStack(app, part("SiteCdn"), prefix=prefix, **kw())
    LogCdnStack(app, part("LogCdn"), prefix=prefix, **kw())
    InventoryTableStack(app, part("InventoryTable"), prefix=prefix, **kw())
    ValidationStack(app, part("Validation"), prefix=prefix, **kw())
    ipam = IpamStack(app, part("Ipam"), **kw())
    IpamExportStack(app, part("IpamExport"), ipam_stack=ipam, **kw()).add_stack_dependency(ipam)
    EbsVolumeStack(app, part("EbsVolume"), prefix=prefix, **kw())
    network = EksNetworkStack(app, part("EksNetwork"), **kw())
    TransitVpcStack(app, part("TransitVpc"), prefix=prefix, **kw())
    EksAddonsStack(app, part("EksAddons"), prefix=prefix, **kw())
    EksClusterStack(app, part("EksCluster"), prefix=prefix, **kw())
    EksAutoStack(app, part("EksAuto"), prefix=prefix, **kw())
    StreamStack(app, part("Stream"), prefix=prefix, **kw())
    WarehouseStack(app, part("Warehouse"), prefix=prefix, vpc=network.vpc,
                   **kw()).add_stack_dependency(network)
    WalBucketStack(app, part("WalBucket"), **kw())
    OrdersCsvStack(app, part("OrdersCsv"), **kw())
    TemplateBucketStack(app, part("TemplateBucket"), **kw())
    TrainingDataStack(app, part("TrainingData"), **kw())
    SyncBucketsStack(app, part("SyncBuckets"), **kw())
    FolderBucketStack(app, part("FolderBucket"), prefix=prefix, **kw())
    FrontendStack(app, part("Frontend"), **kw())
    PermissionsStack(app, part("Permissions"), prefix=prefix, **kw())
    CommerceCsvStack(app, part("CommerceCsv"), prefix=prefix, **kw())


app = cdk.App()
# The VPCs' zone lookup is answered from context, so synth makes no AWS call.
app.node.set_context(
    f"availability-zones:account={app.node.try_get_context('account')}"
    f":region={app.node.try_get_context('region')}",
    app.node.try_get_context("azs").split(","),
)
build(app)
app.synth()
