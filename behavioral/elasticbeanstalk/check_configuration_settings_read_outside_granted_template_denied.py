"""configuration-settings-read-outside-granted-template-denied."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "configuration-settings-read-outside-granted-template-denied"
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


def _remove_role(iam, role):
    for name in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=name)
    iam.delete_role(RoleName=role)


def _python_stack(eb) -> str:
    stacks = eb.list_available_solution_stacks()["SolutionStacks"]
    pick = sorted(s for s in stacks if "Amazon Linux 2023" in s and "running Python" in s)
    assert pick, f"none of the {len(stacks)} solution stacks is an Amazon Linux 2023 Python stack"
    return pick[-1]


def _as_role(ctx, sts, role_arn):
    """An Elastic Beanstalk client for the assumed role, retried while its trust propagates."""
    err = None
    for attempt in range(10):
        try:
            got = sts.assume_role(RoleArn=role_arn, RoleSessionName="sim2real-read")["Credentials"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied":
                raise
            err = exc
            time.sleep(min(2 ** attempt, 10))
            continue
        return ctx.client("elasticbeanstalk", creds={
            "aws_access_key_id": got["AccessKeyId"],
            "aws_secret_access_key": got["SecretAccessKey"],
            "aws_session_token": got["SessionToken"],
        })
    raise AssertionError(f"assuming the role kept failing: {err}")


def _settings(client, app, template) -> list:
    return client.describe_configuration_settings(
        ApplicationName=app, TemplateName=template
    )["ConfigurationSettings"]


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DescribeConfigurationSettings authorizes on the configurationtemplate resource: a caller
    granted one template reads its settings and is refused the other template in the same application.

    Reference: https://docs.aws.amazon.com/elasticbeanstalk/latest/dg/AWSHowTo.iam.policies.actions.html
    """
    eb = ctx.client("elasticbeanstalk")
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    arn_base = f"arn:aws:elasticbeanstalk:{ctx.region}:{ctx.account}"
    stack = _python_stack(eb)
    # Saved templates live in the Region's Elastic Beanstalk bucket, named by the service.
    storage = eb.create_storage_location()["S3Bucket"]

    app = ctx.unique_name("sim2real-ebread-")
    eb.create_application(ApplicationName=app, Tags=[{"Key": "sim2real", "Value": "eb-read"}])
    ctx.on_cleanup(_gone(
        lambda: eb.delete_application(ApplicationName=app, TerminateEnvByForce=True),
        "InvalidParameterValue",
    ))
    granted, withheld = "sim2real-granted", "sim2real-withheld"
    for name in (granted, withheld):
        eb.create_configuration_template(
            ApplicationName=app, TemplateName=name, SolutionStackName=stack
        )
        ctx.on_cleanup(_gone(
            lambda n=name: eb.delete_configuration_template(ApplicationName=app, TemplateName=n),
            "InvalidParameterValue",
        ))

    role = ctx.unique_name("sim2real-ebread-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
        "Action": "sts:AssumeRole",
    }]}
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": "eb-read"}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_gone(lambda: _remove_role(iam, role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="one-template", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            # Every template of the application is readable in S3, so only the
            # Elastic Beanstalk resource grant tells the two templates apart.
            "Effect": "Allow",
            "Action": "s3:GetObject",
            "Resource": f"arn:aws:s3:::{storage}/resources/templates/{app}/*",
        }, {
            "Effect": "Allow",
            "Action": ["s3:ListBucket", "s3:GetBucketLocation"],
            "Resource": f"arn:aws:s3:::{storage}",
        }, {
            "Effect": "Allow",
            "Action": "elasticbeanstalk:DescribeConfigurationSettings",
            "Resource": f"{arn_base}:configurationtemplate/{app}/{granted}",
        }],
    }))
    reader = _as_role(ctx, sts, role_arn)

    # Positive control on the granted template, retried only while the policy propagates.
    seen = None
    for attempt in range(10):
        try:
            seen = _settings(reader, app, granted)
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied":
                raise
            time.sleep(min(2 ** attempt, 10))
    assert seen is not None, "the granted template stayed unreadable after the policy propagated"
    assert [s.get("TemplateName") for s in seen] == [granted], (
        f"the granted read returned templates {[s.get('TemplateName') for s in seen]!r}"
    )
    assert seen[0].get("OptionSettings"), "the granted template came back with no option settings"

    # The withheld template exists: the caller that created it reads it.
    owner_view = _settings(eb, app, withheld)
    assert [s.get("TemplateName") for s in owner_view] == [withheld], (
        f"the owner's read of the other template returned {[s.get('TemplateName') for s in owner_view]!r}"
    )

    try:
        leaked = _settings(reader, app, withheld)
    except ClientError as exc:
        refused = (exc.response["Error"]["Code"], exc.response["Error"].get("Message"))
    else:
        raise AssertionError(f"the ungranted template was readable: {len(leaked)} setting set(s)")
    expected = (
        f"User: arn:aws:sts::{ctx.account}:assumed-role/{role}/sim2real-read is not authorized to "
        f"perform: elasticbeanstalk:DescribeConfigurationSettings on resource: "
        f"{arn_base}:configurationtemplate/{app}/{withheld}"
    )
    assert refused == ("AccessDenied", expected), (
        f"reading the template the policy does not grant gave {refused!r}"
    )

    # The grant still holds after the refusal: the granted template reads the same way again.
    again = _settings(reader, app, granted)
    assert [s.get("TemplateName") for s in again] == [granted], (
        f"the granted template read back as {[s.get('TemplateName') for s in again]!r} after the refusal"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
