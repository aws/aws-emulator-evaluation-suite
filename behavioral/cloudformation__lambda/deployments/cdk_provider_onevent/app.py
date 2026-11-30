#!/usr/bin/env python3
"""CDK app: two custom resources behind one custom_resources.Provider with an onEvent handler only.

Ok answers every request with its Value echoed in Data. Bad, created after Ok, raises on Create
when mode=fail, so the stack rolls back; with mode=ok it answers like Ok.

The CliCredentialsStackSynthesizer publishes the framework's asset to a bucket the check owns, so
no `cdk bootstrap` is needed. Context: stack_name, account, region, asset_bucket, mode, value,
refusal.
"""
import aws_cdk as cdk
from aws_cdk import aws_lambda as lambda_
from aws_cdk import custom_resources as cr

ON_EVENT = """
def handler(event, context):
    props = event['ResourceProperties']
    if event['RequestType'] == 'Create' and props.get('Refuse'):
        raise RuntimeError(props['Refuse'])
    return {
        'PhysicalResourceId': event.get('PhysicalResourceId') or props['Name'],
        'Data': {'Echo': props['Value'], 'RequestType': event['RequestType']},
    }
"""


class ProviderStack(cdk.Stack):
    def __init__(self, scope, construct_id, *, mode, value, refusal, **kwargs):
        super().__init__(scope, construct_id, **kwargs)
        on_event = lambda_.Function(
            self, "OnEvent",
            runtime=lambda_.Runtime.PYTHON_3_13,
            handler="index.handler",
            code=lambda_.Code.from_inline(ON_EVENT),
            timeout=cdk.Duration.seconds(30),
        )
        provider = cr.Provider(self, "Provider", on_event_handler=on_event)
        ok = cdk.CustomResource(
            self, "Ok", service_token=provider.service_token,
            properties={"Name": "ok", "Value": value})
        bad = cdk.CustomResource(
            self, "Bad", service_token=provider.service_token,
            properties={"Name": "bad", "Value": value,
                        "Refuse": refusal if mode == "fail" else ""})
        bad.node.add_dependency(ok)
        cdk.CfnOutput(self, "OkEcho", value=ok.get_att_string("Echo"))
        cdk.CfnOutput(self, "OkRequestType", value=ok.get_att_string("RequestType"))
        cdk.CfnOutput(self, "OkId", value=ok.ref)


app = cdk.App()
ctx = app.node.try_get_context
ProviderStack(
    app,
    ctx("stack_name") or "CdkProviderOnEventStack",
    mode=ctx("mode") or "ok",
    value=ctx("value") or "v1",
    refusal=ctx("refusal") or "refused",
    synthesizer=cdk.CliCredentialsStackSynthesizer(
        file_assets_bucket_name=ctx("asset_bucket") or "unset-bucket", bucket_prefix="assets/"),
    env=cdk.Environment(account=ctx("account"), region=ctx("region")),
)
app.synth()
