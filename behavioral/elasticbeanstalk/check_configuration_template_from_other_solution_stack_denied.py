"""configuration-template-from-other-solution-stack-denied."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "configuration-template-from-other-solution-stack-denied"
GROUP = "authorization"
SERVICES = ["elasticbeanstalk"]


def _gone(fn, *codes):
    """A cleanup running ``fn``; only the listed not-found codes count as already gone."""

    def run_it() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return run_it


def _role_teardown(iam, role):
    for name in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=name)
    iam.delete_role(RoleName=role)


def _two_stacks(eb) -> tuple[str, str]:
    """Two distinct Amazon Linux 2023 Python stacks from the live catalog: (allowed, other)."""
    listed = eb.list_available_solution_stacks()["SolutionStacks"]
    python = sorted(s for s in listed if "Amazon Linux 2023" in s and "running Python" in s)
    assert len(python) >= 2, f"need two Amazon Linux 2023 Python stacks, the catalog has {python!r}"
    return python[-1], python[-2]


def _assumed(ctx, sts, role_arn):
    """An Elastic Beanstalk client for the assumed role, retried while its trust propagates."""
    reason = None
    for attempt in range(10):
        try:
            c = sts.assume_role(RoleArn=role_arn, RoleSessionName="sim2real-stack")["Credentials"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied":
                raise
            reason = exc
            time.sleep(min(2 ** attempt, 10))
            continue
        return ctx.client("elasticbeanstalk", creds={
            "aws_access_key_id": c["AccessKeyId"],
            "aws_secret_access_key": c["SecretAccessKey"],
            "aws_session_token": c["SessionToken"],
        })
    raise AssertionError(f"assuming the role kept failing: {reason}")


def _listed_templates(eb, app) -> set:
    found = eb.describe_applications(ApplicationNames=[app])["Applications"]
    assert len(found) == 1, f"DescribeApplications returned {len(found)} applications for one name"
    return set(found[0].get("ConfigurationTemplates", []))


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A policy allowing CreateConfigurationTemplate only FromSolutionStack one stack admits a
    template on that stack and refuses one on another stack in the same application.

    Reference: https://docs.aws.amazon.com/elasticbeanstalk/latest/dg/AWSHowTo.iam.policies.actions.html
    """
    eb = ctx.client("elasticbeanstalk")
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    arn_base = f"arn:aws:elasticbeanstalk:{ctx.region}:{ctx.account}"
    allowed_stack, other_stack = _two_stacks(eb)
    # The service writes saved templates to its Regional bucket with the caller's credentials.
    storage = eb.create_storage_location()["S3Bucket"]

    app = ctx.unique_name("sim2real-ebstack-")
    eb.create_application(ApplicationName=app, Tags=[{"Key": "sim2real", "Value": "eb-stack"}])
    ctx.on_cleanup(_gone(
        lambda: eb.delete_application(ApplicationName=app, TerminateEnvByForce=True),
        "InvalidParameterValue",
    ))

    role = ctx.unique_name("sim2real-ebstack-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
        "Action": "sts:AssumeRole",
    }]}
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": "eb-stack"}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_gone(lambda: _role_teardown(iam, role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="one-stack", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": ["s3:GetObject", "s3:PutObject", "s3:ListBucket", "s3:GetBucketLocation"],
            "Resource": [f"arn:aws:s3:::{storage}", f"arn:aws:s3:::{storage}/*"],
        }, {
            "Effect": "Allow",
            "Action": "ec2:DescribeImages",
            "Resource": "*",
        }, {
            "Effect": "Allow",
            "Action": "elasticbeanstalk:CreateConfigurationTemplate",
            "Resource": f"{arn_base}:configurationtemplate/{app}/*",
            "Condition": {"StringEquals": {
                "elasticbeanstalk:FromSolutionStack":
                    f"arn:aws:elasticbeanstalk:{ctx.region}::solutionstack/{allowed_stack}",
            }},
        }],
    }))
    scoped = _assumed(ctx, sts, role_arn)

    # Positive control: the condition's own stack, retried only while the policy propagates.
    made, note = None, None
    for attempt in range(10):
        try:
            made = scoped.create_configuration_template(
                ApplicationName=app, TemplateName="sim2real-on-stack", SolutionStackName=allowed_stack
            )
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied":
                raise
            note = exc.response["Error"].get("Message")
            time.sleep(min(2 ** attempt, 10))
    assert made is not None, f"the allowed stack's template stayed refused: {note!r}"
    assert made["SolutionStackName"] == allowed_stack, (
        f"the template reports stack {made.get('SolutionStackName')!r}, expected {allowed_stack!r}"
    )

    try:
        sneaked = scoped.create_configuration_template(
            ApplicationName=app, TemplateName="sim2real-off-stack", SolutionStackName=other_stack
        )
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"].get("Message"))
    else:
        raise AssertionError(f"a template on the other stack was created: {sneaked.get('TemplateName')!r}")
    expected = (
        f"User: arn:aws:sts::{ctx.account}:assumed-role/{role}/sim2real-stack is not authorized to "
        f"perform: elasticbeanstalk:CreateConfigurationTemplate on resource: "
        f"{arn_base}:configurationtemplate/{app}/sim2real-off-stack"
    )
    assert got == ("AccessDenied", expected), f"the template on another stack was answered {got!r}"

    templates = _listed_templates(eb, app)
    assert templates == {"sim2real-on-stack"}, (
        f"the application lists templates {sorted(templates)!r}, expected only the allowed one"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
