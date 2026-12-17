"""configuration-template-create-outside-in-application-condition-denied."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "configuration-template-create-outside-in-application-condition-denied"
GROUP = "authorization"
SERVICES = ["elasticbeanstalk"]


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {out!r}")


def _gone(fn, *codes):
    """A cleanup running ``fn``; only the listed not-found codes count as already gone."""

    def run_it() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return run_it


def _drop_role(iam, role):
    for name in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=name)
    iam.delete_role(RoleName=role)


def _pick_stack(eb) -> str:
    stacks = eb.list_available_solution_stacks()["SolutionStacks"]
    wanted = sorted(s for s in stacks if "Amazon Linux 2023" in s and "running Python" in s)
    assert wanted, f"no Amazon Linux 2023 Python solution stack among {len(stacks)} listed"
    return wanted[-1]


def _session_client(ctx, sts, role_arn):
    """An Elastic Beanstalk client signed by the assumed role; retries while the trust propagates."""
    last = None
    for attempt in range(10):
        try:
            c = sts.assume_role(RoleArn=role_arn, RoleSessionName="sim2real-tmpl")["Credentials"]
            return ctx.client(
                "elasticbeanstalk",
                creds={
                    "aws_access_key_id": c["AccessKeyId"],
                    "aws_secret_access_key": c["SecretAccessKey"],
                    "aws_session_token": c["SessionToken"],
                },
            )
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied":
                raise
            last = exc
            time.sleep(min(2 ** attempt, 10))
    raise AssertionError(f"the role could not be assumed: {last}")


def _template_names(eb, app) -> set:
    apps = eb.describe_applications(ApplicationNames=[app])["Applications"]
    assert len(apps) == 1, f"DescribeApplications for {app!r} returned {len(apps)} applications"
    return set(apps[0].get("ConfigurationTemplates", []))


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A policy allowing CreateConfigurationTemplate only where InApplication names one application
    lets the caller create a template there and refuses the same request in another application.

    Reference: https://docs.aws.amazon.com/elasticbeanstalk/latest/dg/AWSHowTo.iam.policies.actions.html
    """
    eb = ctx.client("elasticbeanstalk")
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    arn_base = f"arn:aws:elasticbeanstalk:{ctx.region}:{ctx.account}"
    stack = _pick_stack(eb)
    # Templates are saved to the Region's Elastic Beanstalk bucket; its name comes from the service.
    storage = eb.create_storage_location()["S3Bucket"]

    allowed_app = ctx.unique_name("sim2real-ebin-")
    other_app = ctx.unique_name("sim2real-ebout-")
    for app in (allowed_app, other_app):
        eb.create_application(
            ApplicationName=app, Tags=[{"Key": "sim2real", "Value": "eb-in-application"}]
        )
        ctx.on_cleanup(_gone(
            lambda a=app: eb.delete_application(ApplicationName=a, TerminateEnvByForce=True),
            "InvalidParameterValue",
        ))

    role = ctx.unique_name("sim2real-ebtmpl-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
        "Action": "sts:AssumeRole",
    }]}
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": "eb-in-application"}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_gone(lambda: _drop_role(iam, role), "NoSuchEntity"))
    policy = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Action": ["s3:GetObject", "s3:PutObject", "s3:ListBucket", "s3:GetBucketLocation"],
        "Resource": [f"arn:aws:s3:::{storage}", f"arn:aws:s3:::{storage}/*"],
    }, {
        # Elastic Beanstalk resolves the platform's image with the caller's credentials.
        "Effect": "Allow",
        "Action": "ec2:DescribeImages",
        "Resource": "*",
    }, {
        "Effect": "Allow",
        "Action": "elasticbeanstalk:CreateConfigurationTemplate",
        "Resource": f"{arn_base}:configurationtemplate/*",
        "Condition": {"StringEquals": {
            "elasticbeanstalk:InApplication": f"{arn_base}:application/{allowed_app}",
        }},
    }]}
    iam.put_role_policy(RoleName=role, PolicyName="in-application", PolicyDocument=json.dumps(policy))
    scoped = _session_client(ctx, sts, role_arn)
    template = "sim2real-scoped"

    # Positive control: the condition's own application. Retried only while the policy propagates.
    created = None
    last = None
    for attempt in range(10):
        try:
            created = scoped.create_configuration_template(
                ApplicationName=allowed_app, TemplateName=template, SolutionStackName=stack
            )
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied":
                raise
            last = exc.response["Error"].get("Message")
            time.sleep(min(2 ** attempt, 10))
    assert created is not None, f"the allowed application's template was still refused: {last!r}"
    assert created["TemplateName"] == template and created["ApplicationName"] == allowed_app, (
        f"create answered template {created.get('TemplateName')!r} in {created.get('ApplicationName')!r}"
    )
    assert template in _template_names(eb, allowed_app), "the allowed template is not listed"

    got = _refusal(lambda: scoped.create_configuration_template(
        ApplicationName=other_app, TemplateName=template, SolutionStackName=stack
    ))
    expected = (
        f"User: arn:aws:sts::{ctx.account}:assumed-role/{role}/sim2real-tmpl is not authorized to "
        f"perform: elasticbeanstalk:CreateConfigurationTemplate on resource: "
        f"{arn_base}:configurationtemplate/{other_app}/{template}"
    )
    assert got == ("AccessDenied", expected), (
        f"creating the template in an application the condition does not name gave {got!r}"
    )
    assert template not in _template_names(eb, other_app), (
        "the refused template exists in the application the condition excludes"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
