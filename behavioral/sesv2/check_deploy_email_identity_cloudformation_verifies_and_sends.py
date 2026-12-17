"""deploy-email-identity-cloudformation-verifies-and-sends."""
from __future__ import annotations

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "deploy-email-identity-cloudformation-verifies-and-sends"
GROUP = "server-side"
SERVICES = ["sesv2"]

_BASELINE_TAG = {"Key": "sim2real-infra-dns-baseline", "Value": "true"}
_RECIPIENT = "success@simulator.amazonses.com"

_TEMPLATE = """
AWSTemplateFormatVersion: "2010-09-09"
Parameters:
  IdentityName:
    Type: String
Resources:
  Identity:
    Type: AWS::SES::EmailIdentity
    Properties:
      EmailIdentity: !Ref IdentityName
"""


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:deploy", "concern:negative-classes", "dp:api", "plane:data", "requires:dns-baseline")
def run(ctx) -> None:
    """A CloudFormation-deployed AWS::SES::EmailIdentity under an already-verified domain reaches
    VerifiedForSendingStatus=True and SendEmail from it succeeds, while the same call from a
    never-verified identity is rejected."""
    sesv2 = ctx.client("sesv2")
    domain = _baseline_domain(ctx)
    address = f"{ctx.unique_name('sim2real-cfnid-')}@{domain}"

    _deploy_cfn(ctx, _TEMPLATE, {"IdentityName": address})

    identity = sesv2.get_email_identity(EmailIdentity=address)
    assert identity["VerifiedForSendingStatus"] is True, (
        "CloudFormation-deployed email identity under an already-verified domain did not "
        "reach VerifiedForSendingStatus=True"
    )

    content = {
        "Simple": {
            "Subject": {"Data": "sim2real cfn identity send"},
            "Body": {"Text": {"Data": "sim2real cfn identity send body"}},
        }
    }
    resp = sesv2.send_email(
        FromEmailAddress=address,
        Destination={"ToAddresses": [_RECIPIENT]},
        Content=content,
    )
    assert resp["MessageId"], "send_email from a CFN-verified identity returned no MessageId"

    unverified_domain = f"{ctx.unique_name('sim2real-neververified-')}.invalid"
    unverified_address = f"nobody@{unverified_domain}"

    def _unverified_send():
        sesv2.send_email(
            FromEmailAddress=unverified_address,
            Destination={"ToAddresses": [_RECIPIENT]},
            Content=content,
        )

    code = _error_code(_unverified_send)
    assert code == "MessageRejected", (
        f"expected MessageRejected sending from a never-verified identity, got {code!r}"
    )


def _error_code(fn) -> str | None:
    try:
        fn()
    except ClientError as err:
        return err.response["Error"]["Code"]
    return None


def _baseline_domain(ctx) -> str:
    """The account's DNS baseline domain: the apex of its public hosted zone tagged
    _BASELINE_TAG, which SES has verified for sending."""
    route53, sesv2 = ctx.client("route53"), ctx.client("sesv2")
    for page in route53.get_paginator("list_hosted_zones").paginate():
        for z in page["HostedZones"]:
            if z["Config"].get("PrivateZone"):
                continue
            zone_tags = route53.list_tags_for_resource(
                ResourceType="hostedzone", ResourceId=z["Id"].rsplit("/", 1)[-1]
            )["ResourceTagSet"]["Tags"]
            if _BASELINE_TAG in zone_tags:
                domain = z["Name"].rstrip(".")
                identity = sesv2.get_email_identity(EmailIdentity=domain)
                assert identity["VerifiedForSendingStatus"], (
                    f"the DNS baseline domain {domain!r} is not verified for sending in "
                    f"{ctx.region}"
                )
                return domain
    raise AssertionError(
        "no public hosted zone carries the DNS baseline tag, so the account has no verified "
        "domain to send from"
    )


def _deploy_cfn(ctx, template_body: str, parameters: dict[str, str]) -> str:
    cfn = ctx.client("cloudformation")
    stack_name = ctx.unique_name("sim2real-cfnid-stack-")
    cfn.create_stack(
        StackName=stack_name,
        TemplateBody=template_body,
        Parameters=[{"ParameterKey": k, "ParameterValue": v} for k, v in parameters.items()],
        Tags=[{"Key": "sim2real", "Value": stack_name}],
    )
    ctx.on_cleanup(lambda: _delete_stack(ctx, stack_name))
    waiter = cfn.get_waiter("stack_create_complete")
    waiter.wait(StackName=stack_name, WaiterConfig={"Delay": 10, "MaxAttempts": 60})
    return stack_name


def _delete_stack(ctx, stack_name: str) -> None:
    cfn = ctx.client("cloudformation")
    cfn.delete_stack(StackName=stack_name)
    waiter = cfn.get_waiter("stack_delete_complete")
    try:
        waiter.wait(StackName=stack_name, WaiterConfig={"Delay": 10, "MaxAttempts": 60})
    except Exception:
        pass


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
