"""dnssec-list-rejects-forged-next-token."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'dnssec-list-rejects-forged-next-token'
GROUP = 'dnssec-config'
SERVICES = ['route53resolver']

_VPC_ID = re.compile(r"^vpc-[0-9a-f]{8,17}$")
_CONFIG_ID = re.compile(r"^rdsc-[0-9a-f]{8,17}$")
# Enabling or disabling validation on a VPC settles over minutes.
_TRANSITION_WAIT_S = 480
_FORGED_TOKEN = "eyJwYWdlIjogOTk5OX0="
# A refusal is fixed text, then " Trace Id: " and the request's quoted X-Ray trace id.
_TRACE_SEP = " Trace Id: "
_TRACE_ID = re.compile(r'"1-[0-9a-f]{8}-[0-9a-f]{24}"')
_BAD_TOKEN_TEXT = "[RSLVR-01801] The value of NextToken is invalid."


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


def _listed(r53, vpc_id: str) -> list:
    """Every listed DNSSEC config for ``vpc_id``, across all pages."""
    found = []
    for page in r53.get_paginator("list_resolver_dnssec_configs").paginate():
        found += [c for c in page["ResolverDnssecConfigs"] if c["ResourceId"] == vpc_id]
    return found


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListResolverDnssecConfigs lists the VPC's enabled config and answers MaxResults=1 without a
    token, but refuses the same call with a NextToken it never issued: InvalidParameterException
    [RSLVR-01801].

    Reference: https://docs.aws.amazon.com/Route53/latest/APIReference/API_route53resolver_ListResolverDnssecConfigs.html
    """
    ec2 = ctx.client("ec2")
    r53 = ctx.client("route53resolver")
    name = ctx.unique_name("sim2real-behav-r53r-dnssec-tok-")

    vpc = ec2.create_vpc(
        CidrBlock="10.63.0.0/16",
        TagSpecifications=[{
            "ResourceType": "vpc",
            "Tags": [{"Key": "Name", "Value": name}, {"Key": "sim2real", "Value": CHECK}],
        }],
    )["Vpc"]
    vpc_id = vpc["VpcId"]
    ctx.on_cleanup(lambda v=vpc_id: _release(ctx, ec2, r53, v))
    assert _VPC_ID.match(vpc_id), f"CreateVpc returned an id of unexpected shape: {vpc_id!r}"

    cfg = r53.update_resolver_dnssec_config(ResourceId=vpc_id, Validation="ENABLE")[
        "ResolverDNSSECConfig"
    ]
    assert _CONFIG_ID.match(cfg["Id"]), f"UpdateResolverDnssecConfig returned Id {cfg['Id']!r}"
    _settle(r53, vpc_id, "ENABLED", _budget(ctx, 30, _TRANSITION_WAIT_S))

    listed = _listed(r53, vpc_id)
    assert [(c["Id"], c["ValidationStatus"]) for c in listed] == [(cfg["Id"], "ENABLED")], (
        f"the list holds {listed!r} for the VPC"
    )

    first = r53.list_resolver_dnssec_configs(MaxResults=1)["ResolverDnssecConfigs"]
    assert len(first) == 1, f"MaxResults=1 with no token returned {len(first)} configs"

    code, status, message = _refusal(
        lambda: r53.list_resolver_dnssec_configs(MaxResults=1, NextToken=_FORGED_TOKEN)
    )
    assert (code, status) == ("InvalidParameterException", 400), (
        f"a NextToken the service never issued gave {code!r} with HTTP {status}"
    )
    text, _, trace = message.rpartition(_TRACE_SEP)
    assert text == _BAD_TOKEN_TEXT, f"a NextToken the service never issued gave {message!r}"
    assert _TRACE_ID.fullmatch(trace), f"the refusal ends in trace id {trace!r}"

    r53.update_resolver_dnssec_config(ResourceId=vpc_id, Validation="DISABLE")
    final = _settle(r53, vpc_id, "DISABLED", _budget(ctx, 30, _TRANSITION_WAIT_S))
    assert final["Id"] == cfg["Id"], f"Get returned config {final['Id']!r}, update {cfg['Id']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
