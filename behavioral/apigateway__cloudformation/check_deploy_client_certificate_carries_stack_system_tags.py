"""deploy-client-certificate-carries-stack-system-tags."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-client-certificate-carries-stack-system-tags"
GROUP = "deploy"
SERVICES = ["apigateway", "cloudformation"]

_LOGICAL_ID = "GatewayClientCert"


def _template(team: str) -> str:
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            _LOGICAL_ID: {
                "Type": "AWS::ApiGateway::ClientCertificate",
                "Properties": {
                    "Description": "sim2real certificate for backend TLS",
                    "Tags": [{"Key": "team", "Value": team}],
                },
            },
        },
    })


def _settle(cfn, stack_id: str, budget_s: float) -> str:
    """The stack's first status that is no longer in progress, polled every 2 s."""
    deadline = time.monotonic() + budget_s
    while True:
        status = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if not status.endswith("_IN_PROGRESS"):
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack still {status!r} after {budget_s:.0f}s")
        time.sleep(2)


def _budget(ctx, cap: float) -> float:
    left = ctx.time_left()
    return cap if left is None else max(10.0, min(cap, left - 20))


def _drop_stack(cfn, stack_id: str) -> None:
    cfn.delete_stack(StackName=stack_id)
    status = _settle(cfn, stack_id, 240)
    if status != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete ended {status!r}")


def _missing(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` raises; a success raises naming what came back."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call returned {got!r}")


@tags("axis:happy-path", "cap:c1", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A stack's ClientCertificate carries CloudFormation's aws:cloudformation:* tags beside its own,
    on GetClientCertificate and GetTags alike, and keeps them through an in-place tag update.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-properties-resource-tags.html
    """
    cfn = ctx.client("cloudformation")
    agw = ctx.client("apigateway")
    stack_name = ctx.unique_name("sim2real-xsvc-cert-")
    team_v1 = ctx.unique_name("blue-")
    team_v2 = ctx.unique_name("green-")

    stack_id = cfn.create_stack(
        StackName=stack_name, TemplateBody=_template(team_v1),
        Tags=[{"Key": "sim2real", "Value": stack_name}],
    )["StackId"]
    ctx.on_cleanup(lambda sid=stack_id: _drop_stack(cfn, sid))
    status = _settle(cfn, stack_id, _budget(ctx, 300))
    assert status == "CREATE_COMPLETE", f"stack create ended {status!r}, expected CREATE_COMPLETE"

    cert_id = cfn.describe_stack_resource(
        StackName=stack_id, LogicalResourceId=_LOGICAL_ID
    )["StackResourceDetail"]["PhysicalResourceId"]
    system = {
        "aws:cloudformation:stack-name": stack_name,
        "aws:cloudformation:stack-id": stack_id,
        "aws:cloudformation:logical-id": _LOGICAL_ID,
    }
    want = {**system, "team": team_v1, "sim2real": stack_name}

    cert = agw.get_client_certificate(clientCertificateId=cert_id)
    assert cert["clientCertificateId"] == cert_id, (
        f"GetClientCertificate answered id of {len(cert['clientCertificateId'])} chars for the "
        "stack's physical id"
    )
    got = cert.get("tags", {})
    assert got == want, (
        f"GetClientCertificate tags have keys {sorted(got)!r}, expected {sorted(want)!r}; "
        f"system values match: {[got.get(k) == v for k, v in system.items()]!r}"
    )

    arn = f"arn:aws:apigateway:{ctx.region}::/clientcertificates/{cert_id}"
    listed = agw.get_tags(resourceArn=arn).get("tags", {})
    assert listed == want, (
        f"GetTags on the certificate has keys {sorted(listed)!r}, expected {sorted(want)!r}"
    )

    cfn.update_stack(StackName=stack_id, TemplateBody=_template(team_v2))
    status = _settle(cfn, stack_id, _budget(ctx, 300))
    assert status == "UPDATE_COMPLETE", f"stack update ended {status!r}, expected UPDATE_COMPLETE"
    after_id = cfn.describe_stack_resource(
        StackName=stack_id, LogicalResourceId=_LOGICAL_ID
    )["StackResourceDetail"]["PhysicalResourceId"]
    assert after_id == cert_id, "a tag-only update replaced the certificate instead of updating it"
    updated = agw.get_tags(resourceArn=arn).get("tags", {})
    want_v2 = {**system, "team": team_v2, "sim2real": stack_name}
    assert updated == want_v2, (
        f"after the tag update GetTags has keys {sorted(updated)!r} and team={updated.get('team')!r}, "
        f"expected team={team_v2!r}; system values kept: "
        f"{[updated.get(k) == v for k, v in system.items()]!r}"
    )

    _drop_stack(cfn, stack_id)
    got_err = _missing(lambda: agw.get_client_certificate(clientCertificateId=cert_id))
    assert got_err == ("NotFoundException", "Invalid client certificate id specified"), (
        f"reading the certificate after the stack delete gave {got_err!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
