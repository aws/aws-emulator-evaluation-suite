"""acme-binding-delete-arn-length-bounds."""
from __future__ import annotations

import json
import re
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "acme-binding-delete-arn-length-bounds"
GROUP = "validation"
SERVICES = ["acm"]

_MAX_ARN = 200
_PATTERN = (
    "arn:aws[a-z-]*:acm:[a-z0-9-]+:[0-9]{12}:acme-endpoint/[a-zA-Z0-9-]+"
    "/acme-external-account-binding/[a-zA-Z0-9-]+"
)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _deadline(ctx, wanted_s: float) -> float:
    left = ctx.time_left()
    budget = wanted_s if left is None else max(5.0, min(wanted_s, left - 60.0))
    return time.monotonic() + budget


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DeleteAcmeExternalAccountBinding refuses a pattern-valid 201-character ARN on length alone
    and an empty one on length and pattern, leaving the binding; a 200-character ARN naming no
    binding is accepted idempotently, and the binding's own ARN deletes it.
    """
    acm = ctx.client("acm")
    iam = ctx.client("iam")

    role_name = ctx.unique_name("sim2real-behav-acme-len-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "acm-acme.amazonaws.com"},
                "Action": ["sts:AssumeRole", "sts:TagSession", "sts:SetSourceIdentity"],
            }
        ],
    }
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=role_name,
        PolicyName="issue-certificates",
        PolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [{"Effect": "Allow", "Action": ["acm:RequestCertificate"], "Resource": "*"}],
            }
        ),
    )
    ctx.on_cleanup(
        _teardown(
            lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="issue-certificates"),
            "NoSuchEntity",
        )
    )

    endpoint_arn = acm.create_acme_endpoint(
        AuthorizationBehavior="PRE_APPROVED",
        CertificateAuthority={"PublicCertificateAuthority": {"AllowedKeyAlgorithms": ["RSA_2048"]}},
        Contact="NOT_REQUIRED",
        Tags=[{"Key": "sim2real", "Value": role_name}],
    )["AcmeEndpointArn"]
    ctx.on_cleanup(
        _teardown(lambda: acm.delete_acme_endpoint(AcmeEndpointArn=endpoint_arn), "ResourceNotFoundException")
    )
    endpoint_shape = rf"arn:aws[a-z-]*:acm:{re.escape(ctx.region)}:{ctx.account}:acme-endpoint/[a-zA-Z0-9-]+"
    assert re.fullmatch(endpoint_shape, endpoint_arn), f"endpoint ARN has an unexpected form: {endpoint_arn!r}"

    end = _deadline(ctx, 180.0)
    while True:
        status = acm.describe_acme_endpoint(AcmeEndpointArn=endpoint_arn)["AcmeEndpoint"]["Status"]
        if status == "ACTIVE":
            break
        assert status != "FAILED", "the endpoint reached FAILED"
        assert time.monotonic() < end, f"the endpoint never reached ACTIVE; last status {status!r}"
        time.sleep(2)

    # A role is assumable by the service only once IAM has propagated it.
    binding_arn = None
    for attempt in range(10):
        try:
            binding_arn = acm.create_acme_external_account_binding(
                AcmeEndpointArn=endpoint_arn,
                RoleArn=role_arn,
                Tags=[{"Key": "sim2real", "Value": role_name}],
            )["ExternalAccountBinding"]["AcmeExternalAccountBindingArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(
        _teardown(
            lambda b=binding_arn: acm.delete_acme_external_account_binding(AcmeExternalAccountBindingArn=b),
            "ResourceNotFoundException",
        )
    )
    assert binding_arn.startswith(f"{endpoint_arn}/acme-external-account-binding/"), (
        f"binding ARN is not under its endpoint: {binding_arn!r}"
    )
    binding_id = binding_arn.rsplit("/", 1)[1]
    assert binding_id and all(c.isalnum() or c == "-" for c in binding_id), (
        f"binding id holds characters outside [a-zA-Z0-9-]: {binding_id!r}"
    )

    # Botocore enforces the minimum length itself, so the empty value is sent unvalidated.
    raw = ctx.client("acm", config=Config(parameter_validation=False))
    stem = f"{endpoint_arn}/acme-external-account-binding/"
    at_limit = stem + "b" * (_MAX_ARN - len(stem))
    over_limit = stem + "b" * (_MAX_ARN + 1 - len(stem))
    assert len(at_limit) == _MAX_ARN and len(over_limit) == _MAX_ARN + 1, (
        f"built ARNs of {len(at_limit)} and {len(over_limit)} characters"
    )

    code, message = _refusal(
        lambda: acm.delete_acme_external_account_binding(AcmeExternalAccountBindingArn=over_limit)
    )
    assert code == "ValidationException", f"a 201-character ARN was refused with {code!r}: {message!r}"
    # The over-limit ARN matches the pattern, so the length bound is the one constraint reported.
    head = "1 validation error detected: Value '"
    tail = (
        "' at 'acmeExternalAccountBindingArn' failed to satisfy constraint: "
        f"Member must have length less than or equal to {_MAX_ARN}"
    )
    assert message.startswith(head) and message.endswith(tail), (
        f"201-character refusal was {message!r}, expected {head!r} + <arn> + {tail!r}"
    )
    echoed = message[len(head) : len(message) - len(tail)]
    assert len(echoed) == _MAX_ARN + 1 and re.fullmatch(_PATTERN, echoed), (
        f"the refusal echoed a {len(echoed)}-character value that is not a binding ARN"
    )

    code, message = _refusal(lambda: raw.delete_acme_external_account_binding(AcmeExternalAccountBindingArn=""))
    assert code == "ValidationException", f"an empty ARN was refused with {code!r}: {message!r}"
    # An empty value breaks the pattern as well as the minimum, and both are reported.
    member = "Value '' at 'acmeExternalAccountBindingArn' failed to satisfy constraint: Member must"
    empty = (
        f"2 validation errors detected: {member} have length greater than or equal to 1; "
        f"{member} satisfy regular expression pattern: {_PATTERN}"
    )
    assert message == empty, f"empty refusal was {message!r}, expected {empty!r}"

    # The delete is idempotent, so a well-formed boundary-length ARN naming no binding is accepted.
    accepted = acm.delete_acme_external_account_binding(AcmeExternalAccountBindingArn=at_limit)
    status = accepted["ResponseMetadata"]["HTTPStatusCode"]
    assert status == 200, f"a 200-character ARN was answered with HTTP {status!r}"

    kept = acm.describe_acme_external_account_binding(AcmeExternalAccountBindingArn=binding_arn)
    kept_arn = kept["ExternalAccountBinding"]["AcmeExternalAccountBindingArn"]
    assert kept_arn == binding_arn, f"the binding read back as {kept_arn!r} after the bounded deletes"

    acm.delete_acme_external_account_binding(AcmeExternalAccountBindingArn=binding_arn)
    code, message = _refusal(
        lambda: acm.describe_acme_external_account_binding(AcmeExternalAccountBindingArn=binding_arn)
    )
    assert code == "ResourceNotFoundException", f"reading the deleted binding gave {code!r}: {message!r}"
    head = "Could not find ACME external account binding "
    assert message.startswith(head) and message.endswith("."), (
        f"not-found message was {message!r}, expected {head!r} + <arn> + '.'"
    )
    assert re.fullmatch(_PATTERN, message[len(head) : -1]), "the not-found message names no binding ARN"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
