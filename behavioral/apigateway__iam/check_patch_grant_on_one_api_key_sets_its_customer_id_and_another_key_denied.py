"""patch-grant-on-one-api-key-sets-its-customer-id-and-another-key-denied."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "patch-grant-on-one-api-key-sets-its-customer-id-and-another-key-denied"
GROUP = "api-key-access"
SERVICES = ["apigateway", "iam"]

_SESSION = "customer-binding"
_POLICY = "patch-one-key"
_PENDING = {"AccessDenied", "AccessDeniedException", "UnrecognizedClientException"}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _retry_while_pending(fn, what: str):
    """Call ``fn`` while a new role, its grant or its session has not reached every endpoint."""
    pause, last = 1.0, None
    for _ in range(10):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in _PENDING:
                raise
            last = exc
        time.sleep(pause)
        pause = min(pause * 2, 16.0)
    raise AssertionError(f"{what} was still refused after 10 attempts: {last}")


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` raises; a success fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused, it returned {answer!r}")


def _new_key(ctx, apigw, label: str, **extra) -> str:
    key_id = apigw.create_api_key(name=ctx.unique_name(f"sim2real-xsvc-cust-{label}-"),
                                  enabled=True, tags={"sim2real": CHECK}, **extra)["id"]
    ctx.on_cleanup(_teardown(lambda: apigw.delete_api_key(apiKey=key_id), "NotFoundException"))
    return key_id


def _set_customer(client, key_id: str, customer: str) -> dict:
    return client.update_api_key(apiKey=key_id, patchOperations=[
        {"op": "replace", "path": "/customerId", "value": customer}])


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A role allowed apigateway:PATCH on one API key's ARN binds that key to a Marketplace customer
    id, while the same patch on a second key is denied and leaves its customer id as it was.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/sell-api-as-saas-on-aws-marketplace.html
    """
    apigw, iam, sts = ctx.client("apigateway"), ctx.client("iam"), ctx.client("sts")
    partition = sts.get_caller_identity()["Arn"].split(":")[1]
    granted = _new_key(ctx, apigw, "granted")
    original = f"cust-{ctx.unique_name('o')[-8:]}"
    other = _new_key(ctx, apigw, "other", customerId=original)

    role = ctx.unique_name("sim2real-xsvc-cust-role-")[:64]
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"AWS": f"arn:{partition}:iam::{ctx.account}:root"},
        "Action": "sts:AssumeRole"}]}
    iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                    Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    grant = f"arn:{partition}:apigateway:{ctx.region}::/apikeys/{granted}"
    iam.put_role_policy(RoleName=role, PolicyName=_POLICY, PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "apigateway:PATCH", "Resource": grant}]}))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName=_POLICY),
                             "NoSuchEntity"))
    role_arn = f"arn:{partition}:iam::{ctx.account}:role/{role}"
    c = _retry_while_pending(lambda: sts.assume_role(RoleArn=role_arn, RoleSessionName=_SESSION),
                             "assuming the patch role")["Credentials"]
    as_role = ctx.client("apigateway", creds={
        "aws_access_key_id": c["AccessKeyId"], "aws_secret_access_key": c["SecretAccessKey"],
        "aws_session_token": c["SessionToken"]})

    customer = f"cust-{ctx.unique_name('n')[-8:]}"
    patched = _retry_while_pending(lambda: _set_customer(as_role, granted, customer),
                                   "the granted customerId patch")
    assert patched.get("customerId") == customer, (
        f"the granted patch answered customerId {patched.get('customerId')!r}, not {customer!r}")
    seen = apigw.get_api_key(apiKey=granted)
    assert seen.get("customerId") == customer, (
        f"the granted key reads customerId {seen.get('customerId')!r}, expected {customer!r}")

    code, message = _refusal(lambda: _set_customer(as_role, other, customer))
    assert code == "AccessDeniedException", (
        f"patching the ungranted key was refused {code!r}, expected 'AccessDeniedException'")
    # The caller's session ARN sits between these; the tail names the action and the denied key.
    tail = (" is not authorized to perform: apigateway:PATCH on resource: "
            f"arn:{partition}:apigateway:{ctx.region}::/apikeys/{other} because no "
            "identity-based policy allows the apigateway:PATCH action")
    assert message.startswith("User: ") and message.endswith(tail), (
        f"the denial reads {message!r}, expected 'User: <session ARN>' followed by {tail!r}")
    kept = apigw.get_api_key(apiKey=other)
    assert kept.get("customerId") == original, (
        f"the denied key reads customerId {kept.get('customerId')!r}, expected {original!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
