#!/usr/bin/env python3
"""CDK app: s3_deployment.BucketDeployment of in-app data into a bucket of the stack.

mode=ok      -- one deployment into Site, a DESTROY bucket with auto_delete_objects, so the stack
                delete empties and removes it. The deployment's own Delete leaves a bucket the
                stack owns alone.
mode=missing -- a second deployment, after the first, into a bucket name that does not exist;
                retain_on_delete=True, so the rollback's Delete touches nothing.

The deployment handler runs the AWS CLI from a layer the construct bundles. The
CliCredentialsStackSynthesizer publishes every asset to a bucket the check owns, so no
`cdk bootstrap` is needed. Context: stack_name, account, region, asset_bucket, mode, marker,
missing_bucket.
"""
import aws_cdk as cdk
from aws_cdk import aws_s3 as s3
from aws_cdk import aws_s3_deployment as s3deploy


class BucketDeploymentStack(cdk.Stack):
    def __init__(self, scope, construct_id, *, mode, marker, missing_bucket, **kwargs):
        super().__init__(scope, construct_id, **kwargs)
        site = s3.Bucket(self, "Site", removal_policy=cdk.RemovalPolicy.DESTROY,
                         auto_delete_objects=True)
        ok = s3deploy.BucketDeployment(
            self, "Deploy",
            sources=[
                s3deploy.Source.data("hello.txt", marker),
                s3deploy.Source.json_data("conf/settings.json", {"marker": marker}),
            ],
            destination_bucket=site,
            retain_on_delete=False,
        )
        if mode == "missing":
            gone = s3.Bucket.from_bucket_name(self, "Gone", missing_bucket)
            bad = s3deploy.BucketDeployment(
                self, "DeployGone",
                sources=[s3deploy.Source.data("hello.txt", marker)],
                destination_bucket=gone,
                retain_on_delete=True,
            )
            bad.node.add_dependency(ok)
        cdk.CfnOutput(self, "SiteBucket", value=site.bucket_name)


app = cdk.App()
ctx = app.node.try_get_context
BucketDeploymentStack(
    app,
    ctx("stack_name") or "CdkBucketDeploymentStack",
    mode=ctx("mode") or "ok",
    marker=ctx("marker") or "marker",
    missing_bucket=ctx("missing_bucket") or "sim2real-missing-bucket",
    synthesizer=cdk.CliCredentialsStackSynthesizer(
        file_assets_bucket_name=ctx("asset_bucket") or "unset-bucket", bucket_prefix="assets/"),
    env=cdk.Environment(account=ctx("account"), region=ctx("region")),
)
app.synth()
