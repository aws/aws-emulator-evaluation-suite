"""dnssec-update-rejects-vpc-arn-as-resource-id."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'dnssec-update-rejects-vpc-arn-as-resource-id'
GROUP = 'dnssec-config'
SERVICES = ['route53resolver']

_VPC_ID = re.compile(r"^vpc-[0-9a-f]{8,17}$")
_CONFIG_ID = re.compile(r"^rdsc-[0-9a-f]{8,17}$")
# Enabling or disabling validation on a VPC settles over minutes.
_TRANSITION_WAIT_S = 480
# A refusal is fixed text, then " Trace Id: " and the request's quoted X-Ray trace id.
_TRACE_SEP = " Trace Id: "
_TRACE_ID = re.compile(r'"1-[0-9a-f]{8}-[0-9a-f]{24}"')
_BAD_ID_TEXT = "The ID of the resource is invalid."


def _budget(ctx, floor_s: float, cap_s: float) -> float:
    left = ctx.time_left()
    return cap_s if left is None else max(floor_s, min(cap_s, left - 20))


def _refusal(fn):
    """(code, HTTP status, message) of the refusal ``fn`` raises; raise if it succeeds."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        status = exc.response["ResponseMetadata"]["HTTPStatusCode"]
        return err["Code"], status, err.get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _settle(r53, vpc_id: str, want: str, budget_s: float) -> dict:
    """Poll the VPC's DNSSEC config until its status reads ``want``; raise past the budget."""
    deadline = time.monotonic() + budget_s
    while True:
        cfg = r53.get_resolver_dnssec_config(ResourceId=vpc_id)["ResolverDNSSECConfig"]
        if cfg["ValidationStatus"] == want:
            return cfg
        if time.monotonic() > deadline:
            raise AssertionError(
                f"DNSSEC config reads {cfg['ValidationStatus']!r}, not {want!r}, after {budget_s:.0f}s"
            )
        time.sleep(2)


def _release(ctx, ec2, r53, vpc_id: str) -> None:
    """Leave validation DISABLED, then delete the VPC; a config that never disables keeps the VPC."""
    cfg = r53.get_resolver_dnssec_config(ResourceId=vpc_id)["ResolverDNSSECConfig"]
    if cfg["ValidationStatus"] in ("ENABLED", "ENABLING"):
        r53.update_resolver_dnssec_config(ResourceId=vpc_id, Validation="DISABLE")
    _settle(r53, vpc_id, "DISABLED", _budget(ctx, 30, _TRANSITION_WAIT_S))
    _delete_vpc(ctx, ec2, vpc_id)


def _delete_vpc(ctx, ec2, vpc_id: str) -> None:
    """Delete the VPC, waiting out a bounded number of DependencyViolation answers."""
    deadline = time.monotonic() + _budget(ctx, 20, 120)
    for attempt in range(8):
        try:
            ec2.delete_vpc(VpcId=vpc_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "InvalidVpcID.NotFound":
                return
            if code != "DependencyViolation" or time.monotonic() > deadline:
                raise
        time.sleep(min(2 ** attempt, 15))
    raise AssertionError(f"VPC {vpc_id} still had dependencies after 8 delete attempts")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """UpdateResolverDnssecConfig takes a bare VPC id: the same VPC named by its ARN is refused
    InvalidParameterException with nothing enabled, while the bare id enables validation.

    Reference: https://docs.aws.amazon.com/Route53/latest/APIReference/API_route53resolver_UpdateResolverDnssecConfig.html
    """
    ec2 = ctx.client("ec2")
    r53 = ctx.client("route53resolver")
    name = ctx.unique_name("sim2real-behav-r53r-dnssec-arn-")

    vpc = ec2.create_vpc(
        CidrBlock="10.61.0.0/16",
        TagSpecifications=[{
            "ResourceType": "vpc",
            "Tags": [{"Key": "Name", "Value": name}, {"Key": "sim2real", "Value": CHECK}],
        }],
    )["Vpc"]
    vpc_id = vpc["VpcId"]
    ctx.on_cleanup(lambda v=vpc_id: _release(ctx, ec2, r53, v))
    assert _VPC_ID.match(vpc_id), f"CreateVpc returned an id of unexpected shape: {vpc_id!r}"

    vpc_arn = f"arn:aws:ec2:{ctx.region}:{ctx.account}:vpc/{vpc_id}"
    code, status, message = _refusal(
        lambda: r53.update_resolver_dnssec_config(ResourceId=vpc_arn, Validation="ENABLE")
    )
    assert (code, status) == ("InvalidParameterException", 400), (
        f"naming the VPC by its ARN gave {code!r} with HTTP {status}"
    )
    text, _, trace = message.rpartition(_TRACE_SEP)
    assert text == _BAD_ID_TEXT, f"naming the VPC by its ARN gave {message!r}"
    assert _TRACE_ID.fullmatch(trace), f"the refusal ends in trace id {trace!r}"

    before = r53.get_resolver_dnssec_config(ResourceId=vpc_id)["ResolverDNSSECConfig"]
    assert before["ResourceId"] == vpc_id, f"Get answered for {before['ResourceId']!r}"
    assert before["ValidationStatus"] == "DISABLED", (
        f"after the refused update the VPC's validation reads {before['ValidationStatus']!r}"
    )

    updated = r53.update_resolver_dnssec_config(ResourceId=vpc_id, Validation="ENABLE")
    cfg = updated["ResolverDNSSECConfig"]
    assert _CONFIG_ID.match(cfg["Id"]), f"UpdateResolverDnssecConfig returned Id {cfg['Id']!r}"
    assert cfg["ResourceId"] == vpc_id, f"update answered for {cfg['ResourceId']!r}"
    assert cfg["ValidationStatus"] in ("ENABLING", "ENABLED"), (
        f"ENABLE answered status {cfg['ValidationStatus']!r}"
    )

    settled = _settle(r53, vpc_id, "ENABLED", _budget(ctx, 30, _TRANSITION_WAIT_S))
    assert settled["Id"] == cfg["Id"], f"Get returned config {settled['Id']!r}, update {cfg['Id']!r}"

    r53.update_resolver_dnssec_config(ResourceId=vpc_id, Validation="DISABLE")
    _settle(r53, vpc_id, "DISABLED", _budget(ctx, 30, _TRANSITION_WAIT_S))


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
