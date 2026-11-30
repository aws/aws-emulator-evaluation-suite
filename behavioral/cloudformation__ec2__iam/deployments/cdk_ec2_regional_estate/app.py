#!/usr/bin/env python3
"""An EC2 estate across three regions: roles and a workload in one, an edge stack in each other.

The workload stack runs three instances (one launched from a launch template, one in an isolated
subnet), two security groups, an instance role whose inline policy denies two instance-modify
actions, and an image made from its first instance; each edge stack runs one instance in its own
VPC. Nothing is reachable from outside its VPC: no instance has a public IP and every ingress rule
admits only the VPC's own CIDR. No role holds write or administrator access to the account: the
read-only and operator roles hold read-only policies, and the Bedrock role trusts only Bedrock and
holds nothing, since nothing in the estate invokes a model.

Context:
  account, region -- the environment; region holds the roles and the workload
  edge_regions    -- comma-separated regions that each get an edge stack
  prefix          -- stack names are "<prefix>-<Part>"; every fixed physical name starts with it
  qualifier       -- bootstrap qualifier (the custom-resource handlers are file assets)
  azs             -- comma-separated availability zones of region, the answer to its zone lookup
  edge_azs        -- the same for each edge region, ";"-separated in edge_regions' order
"""
import aws_cdk as cdk
from aws_cdk import RemovalPolicy
from aws_cdk import aws_ec2 as ec2
from aws_cdk import aws_iam as iam
from aws_cdk import custom_resources as cr

_INSTANCE_TYPE = ec2.InstanceType.of(ec2.InstanceClass.T3, ec2.InstanceSize.MICRO)
_DENIED_ACTIONS = ("ec2:ModifyInstanceAttribute", "ec2:ModifyInstanceMetadataOptions")
_OPEN_PORTS = {"OpenSSHPort": 22, "OpenHTTPPort": 80, "OpenHTTPsPort": 443}


def export(stack: cdk.Stack, name: str, value: str, description: str | None = None) -> None:
    """An output exported as "<stack name>-<name>"."""
    cdk.CfnOutput(stack, name, value=value, export_name=f"{stack.stack_name}-{name}",
                  description=description)


def _image() -> ec2.IMachineImage:
    return ec2.AmazonLinuxImage(generation=ec2.AmazonLinuxGeneration.AMAZON_LINUX_2023)


def _console_marker(instance: ec2.Instance, marker: str) -> None:
    """Have the instance write `marker` to its serial console once it boots."""
    instance.user_data.add_commands(f'echo "{marker}" > /dev/console')


def _public_subnet(cidr_mask: int = 24) -> ec2.SubnetConfiguration:
    """A subnet routed to the internet gateway that gives no instance a public IP."""
    return ec2.SubnetConfiguration(name="Public", subnet_type=ec2.SubnetType.PUBLIC,
                                   cidr_mask=cidr_mask, map_public_ip_on_launch=False)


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
            role_name=f"{prefix}-readonly",
            assumed_by=iam.AccountPrincipal(account_id),
            managed_policies=[
                iam.ManagedPolicy.from_aws_managed_policy_name("ReadOnlyAccess"),
                iam.ManagedPolicy.from_aws_managed_policy_name("AmazonS3TablesReadOnlyAccess"),
                vectors_read_only,
            ],
        )
        # The operator role reads the account; it is never granted write or administrator access.
        admin_role = iam.Role(
            self, "ApplicationAdminRole",
            role_name=f"{prefix}-admin",
            assumed_by=iam.AccountPrincipal(account_id),
            managed_policies=[
                iam.ManagedPolicy.from_aws_managed_policy_name("ReadOnlyAccess"),
            ],
        )
        # Bedrock's service role: nothing in the estate invokes a model, so it holds no policy.
        bedrock_role = iam.Role(
            self, "BedrockServiceAccessRole",
            role_name=f"{prefix}-bedrock",
            assumed_by=iam.ServicePrincipal("bedrock.amazonaws.com"),
        )
        export(self, "ReadOnlyRoleName", readonly_role.role_name)
        export(self, "AdminRoleName", admin_role.role_name)
        export(self, "BedrockRoleName", bedrock_role.role_name)
        export(self, "VectorsPolicyName", vectors_read_only.managed_policy_name)


class WorkloadStack(cdk.Stack):
    """A VPC with a public and an isolated subnet, three instances and an image of the first."""

    def __init__(self, scope, construct_id, *, prefix: str, **kwargs):
        super().__init__(scope, construct_id, **kwargs)

        vpc = ec2.Vpc(
            self, "ResourcesVpc",
            max_azs=1,
            nat_gateways=0,
            subnet_configuration=[
                _public_subnet(),
                ec2.SubnetConfiguration(name="Private",
                                        subnet_type=ec2.SubnetType.PRIVATE_ISOLATED,
                                        cidr_mask=24),
            ],
        )
        vpc.apply_removal_policy(RemovalPolicy.DESTROY)

        security_group = ec2.SecurityGroup(self, "SecurityGroup", vpc=vpc,
                                           description="Allow specific inbound traffic",
                                           allow_all_outbound=True)
        # The three ports admit only the VPC itself.
        within_vpc = ec2.Peer.ipv4(vpc.vpc_cidr_block)
        security_group.add_ingress_rule(within_vpc, ec2.Port.tcp(22), "Allow SSH access")
        security_group.add_ingress_rule(within_vpc, ec2.Port.tcp(80), "Allow HTTP access")
        security_group.add_ingress_rule(within_vpc, ec2.Port.tcp(443), "Allow HTTPS access")
        unused_security_group = ec2.SecurityGroup(self, "SecurityGroup1", vpc=vpc,
                                                  allow_all_outbound=True)

        role = iam.Role(
            self, "EC2InstanceRole",
            role_name=f"{prefix}-instance-role",
            assumed_by=iam.ServicePrincipal("ec2.amazonaws.com"),
        )
        role.add_managed_policy(
            iam.ManagedPolicy.from_aws_managed_policy_name("AmazonSSMManagedInstanceCore"))
        deny_policy = iam.Policy(
            self, "EC2DenyPolicy",
            policy_name=f"{prefix}-deny-modify",
            statements=[
                iam.PolicyStatement(effect=iam.Effect.DENY, actions=list(_DENIED_ACTIONS),
                                    resources=["*"]),
            ],
        )
        role.attach_inline_policy(deny_policy)
        instance_profile = iam.InstanceProfile(
            self, "InstanceProfile",
            instance_profile_name=f"{prefix}-instance-profile",
            role=role,
        )

        instance = ec2.Instance(
            self, "WebServerInstance",
            vpc=vpc,
            vpc_subnets=ec2.SubnetSelection(subnet_type=ec2.SubnetType.PUBLIC),
            security_group=security_group,
            instance_type=_INSTANCE_TYPE,
            machine_image=_image(),
            require_imdsv2=True,
            instance_profile=instance_profile,
        )
        instance.apply_removal_policy(RemovalPolicy.DESTROY)

        launch_template = ec2.CfnLaunchTemplate(
            self, "LaunchTemplate",
            launch_template_name=f"{prefix}-lt",
            launch_template_data=ec2.CfnLaunchTemplate.LaunchTemplateDataProperty(
                instance_type=_INSTANCE_TYPE.to_string(),
                image_id=_image().get_image(self).image_id,
                security_group_ids=[security_group.security_group_id],
                block_device_mappings=[
                    ec2.CfnLaunchTemplate.BlockDeviceMappingProperty(
                        device_name="/dev/xvda",
                        ebs=ec2.CfnLaunchTemplate.EbsProperty(volume_size=8, volume_type="gp3"),
                    ),
                ],
                metadata_options=ec2.CfnLaunchTemplate.MetadataOptionsProperty(
                    http_tokens="required"),
            ),
        )
        template_instance = ec2.CfnInstance(
            self, "LaunchTemplateInstance",
            launch_template=ec2.CfnInstance.LaunchTemplateSpecificationProperty(
                launch_template_id=launch_template.ref, version="1"),
            subnet_id=vpc.public_subnets[0].subnet_id,
        )
        template_instance.apply_removal_policy(RemovalPolicy.DESTROY)
        template_instance.node.add_dependency(launch_template)

        ami_name = f"{prefix}-ami"
        instance_arn = (f"arn:{self.partition}:ec2:{self.region}:{self.account}:"
                        f"instance/{instance.instance_id}")
        image_arns = f"arn:{self.partition}:ec2:{self.region}::image/*"
        snapshot_arns = f"arn:{self.partition}:ec2:{self.region}::snapshot/*"
        cr.AwsCustomResource(
            self, "CreateAmi",
            on_create=cr.AwsSdkCall(
                service="EC2",
                action="createImage",
                parameters={
                    "InstanceId": instance.instance_id,
                    "Name": ami_name,
                    "Description": "AMI created from existing EC2 instance using CDK",
                },
                physical_resource_id=cr.PhysicalResourceId.from_response("ImageId"),
            ),
            on_delete=cr.AwsSdkCall(
                service="EC2",
                action="deregisterImage",
                # The image's root snapshot goes with it, so the stack leaves no snapshot behind.
                parameters={"ImageId": cr.PhysicalResourceIdReference(),
                            "DeleteAssociatedSnapshots": True},
            ),
            policy=cr.AwsCustomResourcePolicy.from_statements([
                iam.PolicyStatement(actions=["ec2:CreateImage"],
                                    resources=[instance_arn, image_arns, snapshot_arns]),
                iam.PolicyStatement(actions=["ec2:DeregisterImage"], resources=[image_arns]),
                iam.PolicyStatement(actions=["ec2:DeleteSnapshot"], resources=[snapshot_arns]),
            ]),
            install_latest_aws_sdk=False,
        )

        private_instance = ec2.Instance(
            self, "PrivateInstance",
            vpc=vpc,
            vpc_subnets=ec2.SubnetSelection(subnet_type=ec2.SubnetType.PRIVATE_ISOLATED),
            instance_type=_INSTANCE_TYPE,
            machine_image=_image(),
            require_imdsv2=True,
        )
        private_instance.apply_removal_policy(RemovalPolicy.DESTROY)
        _console_marker(private_instance, f"{prefix} private instance booted")

        export(self, "PrivateInstanceId", private_instance.instance_id)
        export(self, "PrivateInstancePrivateIp", private_instance.instance_private_ip)
        export(self, "PrivateSubnetId", vpc.isolated_subnets[0].subnet_id)
        export(self, "RoleName", role.role_name)
        export(self, "RoleArn", role.role_arn)
        export(self, "VpcId", vpc.vpc_id, "The ID of the VPC")
        export(self, "RestrictedActionModifyInstanceAttribute", _DENIED_ACTIONS[0])
        export(self, "RestrictedActionModifyInstanceMetadataOptions", _DENIED_ACTIONS[1])
        export(self, "SecurityGroupId", security_group.security_group_id)
        export(self, "UnusedSecurityGroupId", unused_security_group.security_group_id)
        export(self, "PublicSubnetId", vpc.public_subnets[0].subnet_id)
        export(self, "InstanceProfileName", instance_profile.instance_profile_name)
        export(self, "AMIName", ami_name)
        export(self, "LaunchTemplateId", launch_template.ref)
        export(self, "InstanceId", instance.instance_id, "The ID of the EC2 instance")
        export(self, "LaunchTemplateInstanceId", template_instance.ref,
               "The ID of the EC2 instance")
        export(self, "NUMEC2Running", "3", "The number of EC2 instances")
        export(self, "NUMSubnets", "1")
        for name, port in _OPEN_PORTS.items():
            export(self, name, str(port))
        export(self, "StackName", self.stack_name, "Name of the Stack")
        export(self, "StackId", self.stack_id, "Name of the Stack")
        export(self, "PrivateIPOfInstanceWithoutLaunchTemplate", instance.instance_private_ip)
        export(self, "PrivateIPOfInstanceWithLaunchTemplate", template_instance.attr_private_ip)


class EdgeStack(cdk.Stack):
    """A VPC with one public subnet and one instance; deployed the same way in each edge region."""

    def __init__(self, scope, construct_id, *, prefix: str, **kwargs):
        super().__init__(scope, construct_id, **kwargs)

        vpc = ec2.Vpc(self, "ResourcesVpc", max_azs=1, nat_gateways=0,
                      subnet_configuration=[_public_subnet()])
        vpc.apply_removal_policy(RemovalPolicy.DESTROY)

        instance = ec2.Instance(
            self, "WebServerInstance",
            vpc=vpc,
            vpc_subnets=ec2.SubnetSelection(subnet_type=ec2.SubnetType.PUBLIC),
            instance_type=_INSTANCE_TYPE,
            machine_image=_image(),
            require_imdsv2=True,
        )
        instance.apply_removal_policy(RemovalPolicy.DESTROY)
        _console_marker(instance, f"{prefix} edge instance booted in {self.region}")

        export(self, "VpcId", vpc.vpc_id, "The ID of the VPC")
        export(self, "InstanceId", instance.instance_id, "The ID of the EC2 instance")
        export(self, "PublicSubnetId", vpc.public_subnets[0].subnet_id,
               "The ID of the VPCs Public Subnet")
        export(self, "NUMEC2Running", "1", "The number of EC2 instances")
        export(self, "PrivateIPOfInstance", instance.instance_private_ip,
               "The Private IP address of the Instance created without LaunchTemplate")
        export(self, "StackId", self.stack_id, "Name of the Stack")


def build(app: cdk.App) -> None:
    """The primary region's roles and workload stacks, and an edge stack in each edge region."""
    node = app.node
    account, prefix = node.try_get_context("account"), node.try_get_context("prefix")
    primary = node.try_get_context("region")
    qualifier = node.try_get_context("qualifier")

    def stack_kwargs(region: str) -> dict:
        return {"env": cdk.Environment(account=account, region=region),
                "synthesizer": cdk.DefaultStackSynthesizer(qualifier=qualifier)}

    AppRolesStack(app, f"{prefix}-AppRoles", prefix=prefix, **stack_kwargs(primary))
    WorkloadStack(app, f"{prefix}-Workload", prefix=prefix, **stack_kwargs(primary))
    for region in edge_regions(app):
        EdgeStack(app, f"{prefix}-EC2Edge-{region}", prefix=prefix, **stack_kwargs(region))


def edge_regions(app: cdk.App) -> list[str]:
    """The regions that each get an edge stack, in context order."""
    return app.node.try_get_context("edge_regions").split(",")


def answer_zone_lookup(app: cdk.App, region: str, azs: str) -> None:
    """Answer the zone lookup of every VPC in `region` from context, so synth makes no AWS call."""
    app.node.set_context(
        f"availability-zones:account={app.node.try_get_context('account')}:region={region}",
        azs.split(","),
    )


app = cdk.App()
answer_zone_lookup(app, app.node.try_get_context("region"), app.node.try_get_context("azs"))
for _region, _azs in zip(edge_regions(app), app.node.try_get_context("edge_azs").split(";"),
                         strict=True):
    answer_zone_lookup(app, _region, _azs)
build(app)
app.synth()
