"""deploy-configuration-set-cloudformation-behaves."""
from __future__ import annotations

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "deploy-configuration-set-cloudformation-behaves"
GROUP = "server-side"
SERVICES = ["sesv2"]

_BASELINE_TAG = {"Key": "sim2real-infra-dns-baseline", "Value": "true"}
_RECIPIENT = "success@simulator.amazonses.com"

_TEMPLATE = """
AWSTemplateFormatVersion: "2010-09-09"
Parameters:
  ConfigSetName:
    Type: String
Resources:
  ConfigSet:
    Type: AWS::SES::ConfigurationSet
    Properties:
      Name: !Ref ConfigSetName
      SendingOptions:
        SendingEnabled: false
"""


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:deploy", "concern:negative-classes", "concern:representation", "dp:api", "plane:data", "requires:dns-baseline")
def run(ctx) -> None:
    """A CloudFormation-deployed configuration set with SendingEnabled=false makes SendEmail through
    it fail with SendingPausedException, not merely reach CREATE_COMPLETE, while an ordinary send
    with no configuration set still succeeds."""
    sesv2 = ctx.client("sesv2")
    from_address = f"{ctx.unique_name('sim2real-cfncs-')}@{_baseline_domain(ctx)}"

    cfg_set_name = ctx.unique_name("sim2real-cfncs-")
    _deploy_cfn(ctx, _TEMPLATE, {"ConfigSetName": cfg_set_name})

    described = sesv2.get_configuration_set(ConfigurationSetName=cfg_set_name)
    assert described["SendingOptions"]["SendingEnabled"] is False, (
        "CloudFormation-deployed configuration set does not reflect the declared "
        "SendingOptions.SendingEnabled=false"
    )

    content = {
        "Simple": {
            "Subject": {"Data": "sim2real cfn config-set positive control"},
            "Body": {"Text": {"Data": "sim2real cfn config-set positive control body"}},
        }
    }

    # Positive control: an ordinary send with no configuration set succeeds.
    control_resp = sesv2.send_email(
        FromEmailAddress=from_address,
        Destination={"ToAddresses": [_RECIPIENT]},
        Content=content,
    )
    assert control_resp.get("MessageId"), (
        f"expected the positive-control SendEmail (no configuration set) to return a "
        f"MessageId, got {control_resp!r}"
    )

    # Same send, routed through the CFN-deployed, sending-disabled configuration set: rejected.
    def _paused_send():
        sesv2.send_email(
            FromEmailAddress=from_address,
            Destination={"ToAddresses": [_RECIPIENT]},
            Content=content,
            ConfigurationSetName=cfg_set_name,
        )

    code = _error_code(_paused_send)
    assert code == "SendingPausedException", (
        f"expected SendingPausedException from the sending-disabled configuration set, got {code!r}"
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
    stack_name = ctx.unique_name("sim2real-cfncs-stack-")
    cfn.create_stack(
        StackName=stack_name,
        TemplateBody=template_body,
        Parameters=[{"ParameterKey": k, "ParameterValue": v} for k, v in parameters.items()],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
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
