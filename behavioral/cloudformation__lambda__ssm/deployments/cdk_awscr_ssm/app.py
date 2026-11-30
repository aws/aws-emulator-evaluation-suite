#!/usr/bin/env python3
"""CDK app: AwsCustomResource SDK calls against SSM Parameter Store.

mode=put      -- onCreate PutParameter, onDelete DeleteParameter; the Version field is an output.
mode=missing  -- onCreate GetParameter of a parameter that does not exist.
mode=ignored  -- the same GetParameter with ignoreErrorCodesMatching=ParameterNotFound.

The CliCredentialsStackSynthesizer publishes the handler asset to a bucket the check owns, so no
`cdk bootstrap` is needed. Context: stack_name, account, region, asset_bucket, mode, param, value.
"""
import aws_cdk as cdk
from aws_cdk import custom_resources as cr


class AwsCustomResourceStack(cdk.Stack):
    def __init__(self, scope, construct_id, *, mode, param, value, **kwargs):
        super().__init__(scope, construct_id, **kwargs)
        policy = cr.AwsCustomResourcePolicy.from_sdk_calls(
            resources=cr.AwsCustomResourcePolicy.ANY_RESOURCE)
        if mode == "put":
            call = cr.AwsCustomResource(
                self, "Put",
                on_create=cr.AwsSdkCall(
                    service="SSM", action="putParameter",
                    parameters={"Name": param, "Value": value, "Type": "String"},
                    physical_resource_id=cr.PhysicalResourceId.of(param)),
                on_delete=cr.AwsSdkCall(
                    service="SSM", action="deleteParameter", parameters={"Name": param}),
                policy=policy,
                install_latest_aws_sdk=False,
            )
            cdk.CfnOutput(self, "Version", value=call.get_response_field("Version"))
        else:
            cr.AwsCustomResource(
                self, "Get",
                on_create=cr.AwsSdkCall(
                    service="SSM", action="getParameter", parameters={"Name": param},
                    physical_resource_id=cr.PhysicalResourceId.of(param),
                    ignore_error_codes_matching="ParameterNotFound" if mode == "ignored" else None),
                policy=policy,
                install_latest_aws_sdk=False,
            )


app = cdk.App()
ctx = app.node.try_get_context
AwsCustomResourceStack(
    app,
    ctx("stack_name") or "CdkAwsCustomResourceStack",
    mode=ctx("mode") or "put",
    param=ctx("param") or "/sim2real/awscr",
    value=ctx("value") or "v1",
    synthesizer=cdk.CliCredentialsStackSynthesizer(
        file_assets_bucket_name=ctx("asset_bucket") or "unset", bucket_prefix="assets/"),
    env=cdk.Environment(account=ctx("account"), region=ctx("region")),
)
app.synth()
