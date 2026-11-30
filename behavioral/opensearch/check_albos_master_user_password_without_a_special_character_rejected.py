"""albos-master-user-password-without-a-special-character-rejected."""
from __future__ import annotations

import json
import sys

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "albos-master-user-password-without-a-special-character-rejected"
GROUP = "validation"
SERVICES = ["opensearch"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateDomain refuses an internal-database admin password with upper, lower and digits but no
    special character with ValidationException and creates nothing; adding one is accepted.
    """
    osc = ctx.client("opensearch")
    bad = ctx.unique_name("sim2real-ao-")
    good = ctx.unique_name("sim2real-ao-")
    ctx.on_cleanup(lambda: _drop_domain(osc, bad))
    weak = _MASTER.replace("-", "").replace("!", "")
    assert weak.isalnum() and any(ch.isdigit() for ch in weak) and weak != weak.lower(), weak
    code, message = _error(lambda: osc.create_domain(DomainName=bad, AccessPolicies=_policy(ctx, bad), **_SHAPE,
                                           NodeToNodeEncryptionOptions={"Enabled": True},
                                           AdvancedSecurityOptions=_fgac(weak)))
    expected = ("The master user password must contain at least one uppercase letter, one lowercase "
                "letter, one number, and one special character.")
    assert (code, message) == ("ValidationException", expected), (
        f"a master password with no special character should be ValidationException {expected!r}, "
        f"got {code!r}: {message!r}"
    )
    absent = _error(lambda: osc.describe_domain(DomainName=bad))
    assert absent == ("ResourceNotFoundException", f"Domain not found: {bad}"), (
        f"the refused domain must not exist, describe gave {absent!r}"
    )
    status = _create(ctx, osc, good, NodeToNodeEncryptionOptions={"Enabled": True},
                     AdvancedSecurityOptions=_fgac(_MASTER))
    assert (status["DomainName"], status["Created"]) == (good, True), f"the control returned {status!r}"


#: OpenSearch 2.11, one t3.small.search node, 10 GiB gp3, no zone awareness. The service
#: default KMS key is used because a KMS key cannot be deleted immediately.
_SHAPE = {
    "EngineVersion": "OpenSearch_2.11",
    "ClusterConfig": {"InstanceType": "t3.small.search", "InstanceCount": 1,
                      "ZoneAwarenessEnabled": False, "MultiAZWithStandbyEnabled": False},
    "EBSOptions": {"EBSEnabled": True, "VolumeType": "gp3", "VolumeSize": 10},
    "EncryptionAtRestOptions": {"Enabled": True},
    "DomainEndpointOptions": {"EnforceHTTPS": True, "TLSSecurityPolicy": "Policy-Min-TLS-1-2-2019-07"},
}
#: An FGAC admin password meeting every complexity class (never asserted).
_MASTER = "Fl1nt-Analytics!"


def _fgac(password):
    return {"Enabled": True, "InternalUserDatabaseEnabled": True,
            "MasterUserOptions": {"MasterUserName": "admin", "MasterUserPassword": password}}


def _policy(ctx, name):
    """Access policy granting es:* on the domain to any principal of this account."""
    return json.dumps({"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"AWS": "*"}, "Action": "es:*",
        "Resource": f"arn:aws:es:{ctx.region}:{ctx.account}:domain/{name}/*",
        "Condition": {"StringEquals": {"aws:PrincipalAccount": ctx.account}}}]})


def _error(fn) -> tuple[str, str]:
    """(code, message) of the error fn() raises; a success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a rejection, but it succeeded: {result!r}")


def _drop_domain(osc, name):
    """Delete if it exists. The delete is asynchronous and nothing here depends on its completion
    (no VPC, no ENIs), so the teardown does not wait for the domain to vanish."""
    try:
        osc.delete_domain(DomainName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise RuntimeError(f"domain {name}: {exc}") from exc


def _create(ctx, osc, name, **overrides):
    """CreateDomain with the delete registered BEFORE the create."""
    ctx.on_cleanup(lambda: _drop_domain(osc, name))
    kw = {**_SHAPE, "DomainName": name, "AccessPolicies": _policy(ctx, name), **overrides}
    return osc.create_domain(**kw)["DomainStatus"]


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
