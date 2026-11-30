"""osdocstat-fgac-without-node-to-node-encryption-rejected."""
from __future__ import annotations

import json
import time

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "osdocstat-fgac-without-node-to-node-encryption-rejected"
GROUP = "rejection"
SERVICES = ["opensearch"]

_ENGINE_VERSION = "OpenSearch_2.11"
_CLUSTER = {"InstanceType": "t3.small.search", "InstanceCount": 1}
_EBS = {"EBSEnabled": True, "VolumeType": "gp3", "VolumeSize": 10}
_THROTTLE_CODES = ("ThrottlingException", "TooManyRequestsException", "RequestLimitExceeded")
_N2N_MESSAGE = (
    "You must enable node-to-node encryption to use advanced security options."
)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateDomain with advanced security enabled refuses, with the identical ValidationException
    message, both a request that omits NodeToNodeEncryptionOptions outright and one that explicitly
    sets Enabled=False; Enabled=True is accepted and reports advanced security enabled."""
    osc = ctx.client("opensearch")
    account, principal = _identity(ctx)

    omitted = _fgac(principal)
    omitted.pop("NodeToNodeEncryptionOptions")
    _expect_n2n_rejection(ctx, osc, account, omitted, "omitted NodeToNodeEncryptionOptions")

    explicit = _fgac(principal)
    explicit["NodeToNodeEncryptionOptions"] = {"Enabled": False}
    _expect_n2n_rejection(ctx, osc, account, explicit, "explicit Enabled=False")

    accepted_name = ctx.unique_name("sim2real-osds-")
    ctx.on_cleanup(lambda: _delete_domain_quietly(osc, accepted_name))
    accepted = _create(osc, {**_base_request(ctx, accepted_name, account), **_fgac(principal)})
    assert accepted is None, (
        f"expected the same request with NodeToNodeEncryptionOptions.Enabled set to be accepted, got {accepted!r}"
    )
    aso = osc.describe_domain(DomainName=accepted_name)["DomainStatus"].get(
        "AdvancedSecurityOptions") or {}
    assert aso.get("Enabled") is True, (
        f"expected AdvancedSecurityOptions.Enabled=True on {accepted_name}, got {aso!r}"
    )


def _expect_n2n_rejection(ctx, osc, account: str, overrides: dict, what: str) -> None:
    """Assert CreateDomain(overrides) is refused with the exact NodeToNodeEncryption-missing
    message and leaves no domain behind."""
    name = ctx.unique_name("sim2real-osds-")
    ctx.on_cleanup(lambda: _delete_domain_quietly(osc, name))
    refused = _create(osc, {**_base_request(ctx, name, account), **overrides})
    assert refused is not None, (
        f"expected CreateDomain with advanced security ({what}) to be REJECTED, but it was accepted"
    )
    assert refused == ("ValidationException", _N2N_MESSAGE), (
        f"expected ValidationException {_N2N_MESSAGE!r} for advanced security ({what}), got {refused!r}"
    )
    code, message = _describe_error(osc, name)
    assert (code, message) == ("ResourceNotFoundException", f"Domain not found: {name}"), (
        f"expected no domain {name} after the refused create, DescribeDomain said {(code, message)!r}"
    )


def _identity(ctx) -> tuple[str, str]:
    """(account, an IAM principal ARN usable as the FGAC admin user). An assumed-role session ARN
    is mapped back to its role, which is the ARN form FGAC accepts for its admin user."""
    ident = ctx.client("sts").get_caller_identity()
    arn = ident["Arn"]
    if ":assumed-role/" in arn:
        role = arn.split(":assumed-role/", 1)[1].split("/", 1)[0]
        arn = f"arn:aws:iam::{ident['Account']}:role/{role}"
    return ident["Account"], arn


def _base_request(ctx, domain_name: str, account: str) -> dict:
    policy = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:aws:iam::{account}:root"},
            "Action": "es:*",
            "Resource": f"arn:aws:es:{ctx.region}:{account}:domain/{domain_name}/*",
        }],
    }
    return {
        "DomainName": domain_name,
        "EngineVersion": _ENGINE_VERSION,
        "ClusterConfig": dict(_CLUSTER),
        "EBSOptions": dict(_EBS),
        "AccessPolicies": json.dumps(policy),
        "TagList": [{"Key": "sim2real", "Value": CHECK}],
    }


def _fgac(principal: str) -> dict:
    return {
        "EncryptionAtRestOptions": {"Enabled": True},
        "NodeToNodeEncryptionOptions": {"Enabled": True},
        "DomainEndpointOptions": {"EnforceHTTPS": True},
        "AdvancedSecurityOptions": {
            "Enabled": True,
            "InternalUserDatabaseEnabled": False,
            "MasterUserOptions": {"MasterUserARN": principal},
        },
    }


def _create(osc, request: dict):
    """CreateDomain(**request) -> None when accepted, else (code, message). Only throttling is
    retried: it is our call rate, not the service's verdict on the request."""
    last = None
    for attempt in range(12):
        try:
            osc.create_domain(**request)
            return None
        except ClientError as exc:
            last = exc.response["Error"]["Code"]
            if last in _THROTTLE_CODES:
                time.sleep(5.0 * (1 + attempt))
                continue
            return last, exc.response["Error"].get("Message", "")
    raise AssertionError(f"CreateDomain still throttled after 12 attempts (last {last!r})")


def _delete_domain_quietly(osc, domain_name: str) -> None:
    """Idempotent teardown; DeleteDomain is asynchronous. Only not-found is swallowed."""
    try:
        osc.delete_domain(DomainName=domain_name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _describe_error(osc, domain_name: str) -> tuple[str, str]:
    """The (code, message) DescribeDomain raises for *domain_name*. A success is not a code: it
    raises, so an emulator that created the refused domain anyway cannot pass as a naming difference."""
    try:
        status = osc.describe_domain(DomainName=domain_name)["DomainStatus"]
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(
        f"expected no domain {domain_name} after the refused create, but DescribeDomain returned "
        f"it: Created={status.get('Created')!r} Deleted={status.get('Deleted')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
