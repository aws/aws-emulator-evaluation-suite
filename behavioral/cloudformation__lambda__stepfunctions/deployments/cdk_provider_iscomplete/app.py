#!/usr/bin/env python3
"""CDK app: two custom resources behind one custom_resources.Provider with onEvent and isComplete.

onEvent records when the request started; isComplete answers not-complete until `wait` seconds
have passed, then complete with Data. Bad, created after Ok, has its isComplete raise when
mode=fail, so the stack rolls back. The Provider runs isComplete from a Step Functions waiter.

The CliCredentialsStackSynthesizer publishes the framework's assets to a bucket the check owns, so
no `cdk bootstrap` is needed. Context: stack_name, account, region, asset_bucket, mode, refusal.
"""
import aws_cdk as cdk
from aws_cdk import aws_lambda as lambda_
from aws_cdk import custom_resources as cr

ON_EVENT = """
import time


def handler(event, context):
    return {
        'PhysicalResourceId': event.get('PhysicalResourceId') or event['ResourceProperties']['Name'],
        'Data': {'Started': str(int(time.time()))},
    }
"""

IS_COMPLETE = """
import time


def handler(event, context):
    props = event['ResourceProperties']
    if event['RequestType'] == 'Delete':
        return {'IsComplete': True}
    if props.get('Refuse'):
        raise RuntimeError(props['Refuse'])
    started = int(event['Data']['Started'])
    if time.time() - started < int(props['Wait']):
        return {'IsComplete': False}
    return {'IsComplete': True, 'Data': {'Done': 'yes'}}
"""


class WaiterStack(cdk.Stack):
    def __init__(self, scope, construct_id, *, mode, refusal, **kwargs):
        super().__init__(scope, construct_id, **kwargs)
        def fn(name, code):
            return lambda_.Function(
                self, name, runtime=lambda_.Runtime.PYTHON_3_13, handler="index.handler",
                code=lambda_.Code.from_inline(code), timeout=cdk.Duration.seconds(30))
        provider = cr.Provider(
            self, "Provider",
            on_event_handler=fn("OnEvent", ON_EVENT),
            is_complete_handler=fn("IsComplete", IS_COMPLETE),
            query_interval=cdk.Duration.seconds(5),
            total_timeout=cdk.Duration.minutes(5),
        )
        ok = cdk.CustomResource(
            self, "Ok", service_token=provider.service_token,
            properties={"Name": "ok", "Wait": "15", "Refuse": ""})
        bad = cdk.CustomResource(
            self, "Bad", service_token=provider.service_token,
            properties={"Name": "bad", "Wait": "0", "Refuse": refusal if mode == "fail" else ""})
        bad.node.add_dependency(ok)
        cdk.CfnOutput(self, "OkDone", value=ok.get_att_string("Done"))
        cdk.CfnOutput(self, "OkStarted", value=ok.get_att_string("Started"))
        cdk.CfnOutput(self, "WaiterArn", value=provider.node.find_child("waiter-state-machine")
                      .node.default_child.ref)


app = cdk.App()
ctx = app.node.try_get_context
WaiterStack(
    app,
    ctx("stack_name") or "CdkProviderIsCompleteStack",
    mode=ctx("mode") or "ok",
    refusal=ctx("refusal") or "refused",
    synthesizer=cdk.CliCredentialsStackSynthesizer(
        file_assets_bucket_name=ctx("asset_bucket") or "unset-bucket", bucket_prefix="assets/"),
    env=cdk.Environment(account=ctx("account"), region=ctx("region")),
)
app.synth()
