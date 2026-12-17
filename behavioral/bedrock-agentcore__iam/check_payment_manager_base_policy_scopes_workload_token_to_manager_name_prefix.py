"""payment-manager-base-policy-scopes-workload-token-to-manager-name-prefix."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "payment-manager-base-policy-scopes-workload-token-to-manager-name-prefix"
GROUP = "authorization"
SERVICES = ["bedrock-agentcore", "iam"]

_POLICY = "payment-manager-base"
_SESSION = "payments-service"
# Codes a fresh grant or a freshly minted role session answers with until IAM has caught up.
_PROPAGATING = frozenset(
    {"AccessDeniedException", "InvalidClientTokenId", "UnrecognizedClientException"}
)


def _attempt(fn) -> dict:
    """One call's outcome: its result, or the AWS error code and message it raised."""
    try:
        return {"code": None, "message": None, "result": fn()}
    except ClientError as exc:
        err = exc.response["Error"]
        return {"code": err.get("Code"), "message": err.get("Message"), "result": None}


def _until_not_denied(call, *, attempts: int = 8) -> dict:
    """Send ``call`` until IAM stops answering a propagation code, backing off from 2 s."""
    pause = 2.0
    out = _attempt(call)
    for _ in range(attempts - 1):
        if out["code"] not in _PROPAGATING:
            return out
        time.sleep(pause)
        pause = min(pause * 2, 30.0)
        out = _attempt(call)
    return out


def _assert_token(token, what: str) -> None:
    """A workload access token is one printable ASCII string within the modelled 1..131072 length."""
    assert isinstance(token, str), f"{what}: the token is a {type(token).__name__}, not a string"
    assert 1 <= len(token) <= 131072, f"{what}: the token is {len(token)} characters long"
    assert token.isascii() and token.isprintable() and not any(c.isspace() for c in token), (
        f"{what}: the token holds characters outside printable, space-free ASCII"
    )


def _gone_or_raise(fn, not_found: str) -> None:
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] != not_found:
            raise


def _base_policy(region: str, account: str, manager: str, extra: list[str]) -> str:
    """The documented base statements of a Payment Manager service role, plus ``extra`` ARNs."""
    directory = f"arn:aws:bedrock-agentcore:{region}:{account}:workload-identity-directory/default"
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "WorkloadIdentityManagement",
                "Effect": "Allow",
                "Action": [
                    "bedrock-agentcore:CreateWorkloadIdentity",
                    "bedrock-agentcore:DeleteWorkloadIdentity",
                ],
                "Resource": [directory, f"{directory}/workload-identity/*"],
            },
            {
                "Sid": "WorkloadIdentityAccess",
                "Effect": "Allow",
                "Action": ["bedrock-agentcore:GetWorkloadAccessToken"],
                "Resource": [directory, f"{directory}/workload-identity/{manager}-*", *extra],
            },
            {
                "Sid": "PaymentTokenBaseAccess",
                "Effect": "Allow",
                "Action": ["bedrock-agentcore:GetResourcePaymentToken"],
                "Resource": [
                    f"arn:aws:bedrock-agentcore:{region}:{account}:token-vault/default",
                    directory,
                    f"{directory}/workload-identity/{manager}-*",
                ],
            },
        ],
    })


def _delete_manager(control, manager_id: str, minted: dict) -> None:
    """Delete the manager, wait until it reads as gone, then drop its workload identity if left."""
    _gone_or_raise(
        lambda: control.delete_payment_manager(paymentManagerId=manager_id),
        "ResourceNotFoundException",
    )
    deadline = time.monotonic() + 240
    while True:
        try:
            control.get_payment_manager(paymentManagerId=manager_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"payment manager {manager_id} still readable 240s after delete")
        time.sleep(2)
    if minted.get("name"):
        _gone_or_raise(
            lambda: control.delete_workload_identity(name=minted["name"]),
            "ResourceNotFoundException",
        )


@tags(
    "axis:rejection",
    "cap:c7",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """A role holding a Payment Manager's documented base policy mints a workload access token for
    an identity named <manager>-*, is refused one outside that prefix until the policy names it,
    and is refused its manager's own service-linked identity.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/payments-iam-roles.html
    """
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    control = ctx.client("bedrock-agentcore-control")
    data = ctx.client("bedrock-agentcore")
    account, region = ctx.account, ctx.region

    manager = "sim2realwt" + "".join(c for c in ctx.unique_name("") if c.isalnum())[-16:]
    role = ctx.unique_name("sim2real-xsvc-pmsvc-")[:64]
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "bedrock-agentcore.amazonaws.com"},
                "Action": "sts:AssumeRole",
                "Condition": {"StringEquals": {"aws:SourceAccount": account}},
            },
            {
                "Effect": "Allow",
                "Principal": {"AWS": f"arn:aws:iam::{account}:root"},
                "Action": "sts:AssumeRole",
            },
        ],
    }
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda: _gone_or_raise(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=role, PolicyName=_POLICY,
        PolicyDocument=_base_policy(region, account, manager, []),
    )
    ctx.on_cleanup(lambda: _gone_or_raise(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName=_POLICY), "NoSuchEntity"
    ))

    sibling = f"{manager}-sibling"
    outsider = ctx.unique_name("sim2real-xsvc-outside-")
    for name in (sibling, outsider):
        control.create_workload_identity(name=name, tags={"sim2real": CHECK})
        ctx.on_cleanup(lambda n=name: _gone_or_raise(
            lambda: control.delete_workload_identity(name=n), "ResourceNotFoundException"
        ))

    minted: dict = {}
    created = _until_not_denied(lambda: control.create_payment_manager(
        name=manager, authorizerType="AWS_IAM", roleArn=role_arn,
    ))
    assert created["code"] is None, (
        f"CreatePaymentManager with the base policy in place answered {created['code']!r}: "
        f"{created['message']!r}"
    )
    manager_id = created["result"]["paymentManagerId"]
    assert re.fullmatch(r"([0-9a-z]-?){1,100}-[0-9a-z]{10}", manager_id), (
        f"the payment manager id does not match its modelled pattern ({len(manager_id)} characters)"
    )
    ctx.on_cleanup(lambda: _delete_manager(control, manager_id, minted))

    deadline = time.monotonic() + 240
    while True:
        got = control.get_payment_manager(paymentManagerId=manager_id)
        if got["status"] != "CREATING" or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert got["status"] == "READY", f"the payment manager settled in {got['status']!r}"
    own = got["workloadIdentityDetails"]["workloadIdentityArn"].rsplit("/", 1)[-1]
    minted["name"] = own
    assert own.startswith(f"{manager}-"), (
        f"the manager's workload identity {own!r} is not named under its manager's prefix"
    )

    assumed = _until_not_denied(
        lambda: sts.assume_role(RoleArn=role_arn, RoleSessionName=_SESSION)
    )
    assert assumed["code"] is None, f"assuming the service role answered {assumed['code']!r}"
    creds = assumed["result"]["Credentials"]
    as_service = ctx.client("bedrock-agentcore", creds={
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"],
    })

    minted_token = _until_not_denied(
        lambda: as_service.get_workload_access_token(workloadName=sibling)
    )
    assert minted_token["code"] is None, (
        f"the base policy's role was refused a token for {sibling!r}, under its prefix: "
        f"{minted_token['code']!r} {minted_token['message']!r}"
    )
    _assert_token(minted_token["result"]["workloadAccessToken"], "the token under the prefix")

    # The manager's own identity passes the same grant but is linked to the service, which
    # alone may mint its token.
    linked = _until_not_denied(lambda: as_service.get_workload_access_token(workloadName=own))
    assert (linked["code"], linked["message"]) == (
        "ValidationException",
        "WorkloadIdentity is linked to a service and cannot retrieve an access token by the caller.",
    ), f"a token for the manager's own identity answered {linked['code']!r}: {linked['message']!r}"

    outsider_arn = (
        f"arn:aws:bedrock-agentcore:{region}:{account}:workload-identity-directory/default/"
        f"workload-identity/{outsider}"
    )
    refused = _attempt(lambda: as_service.get_workload_access_token(workloadName=outsider))
    assert refused["code"] == "AccessDeniedException", (
        f"a token for an identity outside the prefix answered {refused['code']!r}, "
        "expected 'AccessDeniedException'"
    )
    refusal = refused["message"] or ""
    assert (
        refusal.startswith("User: arn:aws:sts::")
        and " is not authorized to perform: bedrock-agentcore:GetWorkloadAccessToken "
        "on resource: " in refusal
        and refusal.endswith(
            " because no identity-based policy allows the "
            "bedrock-agentcore:GetWorkloadAccessToken action"
        )
    ), (
        "the refusal did not say that no identity-based policy allows GetWorkloadAccessToken "
        f"({len(refusal)} characters)"
    )

    direct = data.get_workload_access_token(workloadName=outsider)["workloadAccessToken"]
    _assert_token(direct, "the owning caller's token for the outside identity")

    iam.put_role_policy(
        RoleName=role, PolicyName=_POLICY,
        PolicyDocument=_base_policy(region, account, manager, [outsider_arn]),
    )
    widened = _until_not_denied(
        lambda: as_service.get_workload_access_token(workloadName=outsider)
    )
    assert widened["code"] is None, (
        f"naming the outside identity in the policy left the identical call refused "
        f"{widened['code']!r}: {widened['message']!r}"
    )
    _assert_token(widened["result"]["workloadAccessToken"], "the token under the widened grant")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
