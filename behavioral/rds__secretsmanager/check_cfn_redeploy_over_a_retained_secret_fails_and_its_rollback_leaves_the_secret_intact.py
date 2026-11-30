"""cfn-redeploy-over-a-retained-secret-fails-and-its-rollback-leaves-the-secret-intact."""

from __future__ import annotations

import json
import time
from pathlib import Path

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cfn-redeploy-over-a-retained-secret-fails-and-its-rollback-leaves-the-secret-intact"
GROUP = "deploy-retention-policy"
SERVICES = ["cloudformation", "secretsmanager"]

_TEMPLATE = Path(__file__).parent / "deployments" / "cfn-retain-vs-delete" / "template.json"
_NOT_FOUND = ("ResourceNotFoundException", "Secrets Manager can't find the specified secret.")


@tags("axis:rejection", "cap:c3", "cap:c4", "concern:deploy", "plane:control")
def run(ctx) -> None:
    """Redeploying a stack whose DeletionPolicy=Retain secret outlived the last delete fails on that
    secret's name and rolls back without touching the retained secret; once it is gone, the same
    redeploy succeeds with a new secret.
    """
    cfn = ctx.client("cloudformation")
    sm = ctx.client("secretsmanager")

    prefix = ctx.unique_name("sim2real-aur-pol-")
    retained_name, dropped_name = f"{prefix}-retained", f"{prefix}-dropped"
    template_body = _TEMPLATE.read_text()
    params = [{"ParameterKey": "NamePrefix", "ParameterValue": prefix}]
    # LIFO: these run after every stack teardown registered below.
    ctx.on_cleanup(lambda: _force_delete_secret(sm, retained_name))
    ctx.on_cleanup(lambda: _force_delete_secret(sm, dropped_name))

    # first deployment, then its delete: the Retain secret outlives the stack
    first = ctx.unique_name("sim2real-aur-stack-")
    _create(ctx, cfn, first, template_body, params)
    assert _wait_terminal(cfn, first) == "CREATE_COMPLETE", f"stack {first} must deploy cleanly"
    retained_arn = _outputs(cfn, first)["RetainedSecretArn"]
    cfn.delete_stack(StackName=first)
    _wait_gone(cfn, first)
    survivor = sm.describe_secret(SecretId=retained_arn)
    assert survivor["Name"] == retained_name and "DeletedDate" not in survivor, (
        f"the Retain secret must outlive its stack, DescribeSecret returned {survivor!r}"
    )

    # THE ACT: redeploy the identical template over the surviving name
    second = ctx.unique_name("sim2real-aur-stack-")
    _create(ctx, cfn, second, template_body, params)
    status = _wait_terminal(cfn, second)
    assert status == "ROLLBACK_COMPLETE", (
        f"a create whose secret name is already taken must roll back, stack {second} ended {status!r}"
    )
    failed = [e for e in _events(cfn, second)
              if e["LogicalResourceId"] == "RetainedSecret" and e["ResourceStatus"] == "CREATE_FAILED"]
    assert len(failed) == 1, f"RetainedSecret must fail its create exactly once, events: {failed!r}"
    reason = failed[0].get("ResourceStatusReason") or ""
    assert retained_name in reason and "already exists" in reason, (
        f"the create must fail because {retained_name!r} already exists, the reason was {reason!r}"
    )

    # the rollback removed only what this stack made: the pre-existing secret is untouched
    after = sm.describe_secret(SecretId=retained_name)
    assert after["ARN"] == retained_arn and "DeletedDate" not in after, (
        f"the rollback must not adopt, delete or schedule the pre-existing secret, got {after!r}"
    )
    value = json.loads(sm.get_secret_value(SecretId=retained_arn)["SecretString"])
    assert value["password"] == "Sim2Real-Retained-1234", (
        f"the pre-existing secret must keep its value through the rollback, got {value!r}"
    )
    assert _secret_error(sm, dropped_name) == _NOT_FOUND, (
        f"the rolled-back stack must leave no {dropped_name!r} behind"
    )
    cfn.delete_stack(StackName=second)
    _wait_gone(cfn, second)

    # restore: with the retained secret gone, the identical redeploy succeeds
    sm.delete_secret(SecretId=retained_arn, ForceDeleteWithoutRecovery=True)
    _poll(lambda: _secret_gone(sm, retained_name), 120.0,
          f"the force-deleted {retained_name} becomes not-found")
    assert _secret_error(sm, retained_name) == _NOT_FOUND, (
        f"the force-deleted {retained_name} must read back not-found, not some other error"
    )
    third = ctx.unique_name("sim2real-aur-stack-")
    _create(ctx, cfn, third, template_body, params)
    status = _wait_terminal(cfn, third)
    assert status == "CREATE_COMPLETE", f"the redeploy must succeed once the name is free, got {status!r}"
    fresh_arn = _outputs(cfn, third)["RetainedSecretArn"]
    assert fresh_arn != retained_arn, (
        f"the redeploy must create a new secret, not resurrect {retained_arn!r}"
    )
    fresh = json.loads(sm.get_secret_value(SecretId=fresh_arn)["SecretString"])
    assert fresh["password"] == "Sim2Real-Retained-1234", f"the new secret holds {fresh!r}"


def _create(ctx, cfn, stack_name: str, body: str, params: list) -> None:
    """CreateStack with its teardown registered on the next statement."""
    cfn.create_stack(StackName=stack_name, TemplateBody=body, Parameters=params,
                     Tags=[{"Key": "sim2real", "Value": "refarch-aur"}])
    ctx.on_cleanup(lambda: _delete_stack(cfn, stack_name))


def _stack_status(cfn, stack_name: str) -> str | None:
    """The stack's status, or None once DescribeStacks by name no longer finds it."""
    try:
        return cfn.describe_stacks(StackName=stack_name)["Stacks"][0]["StackStatus"]
    except ClientError as exc:
        if exc.response["Error"]["Message"] == f"Stack with id {stack_name} does not exist":
            return None
        raise


def _poll(predicate, timeout_s: float, description: str, interval_s: float = 5.0) -> None:
    deadline = time.monotonic() + timeout_s
    while True:
        if predicate():
            return
        if time.monotonic() >= deadline:
            raise AssertionError(f"{description}: not met within {timeout_s}s")
        time.sleep(interval_s)


def _wait_terminal(cfn, stack_name: str) -> str:
    """Poll until the stack leaves every *_IN_PROGRESS state; return that status."""
    seen: list[str | None] = []

    def done() -> bool:
        seen.append(_stack_status(cfn, stack_name))
        return seen[-1] is not None and not seen[-1].endswith("_IN_PROGRESS")

    _poll(done, 600.0, f"stack {stack_name} reaches a terminal state (last {seen[-1:]!r})")
    return seen[-1]


def _wait_gone(cfn, stack_name: str) -> None:
    _poll(lambda: _stack_status(cfn, stack_name) in (None, "DELETE_COMPLETE"), 600.0,
          f"stack {stack_name} is deleted")


def _outputs(cfn, stack_name: str) -> dict:
    stack = cfn.describe_stacks(StackName=stack_name)["Stacks"][0]
    return {o["OutputKey"]: o["OutputValue"] for o in stack["Outputs"]}


def _events(cfn, stack_name: str) -> list[dict]:
    out: list[dict] = []
    for page in cfn.get_paginator("describe_stack_events").paginate(StackName=stack_name):
        out.extend(page["StackEvents"])
    return out


def _secret_error(sm, secret_id: str) -> tuple[str, str]:
    """(code, message) DescribeSecret raises; raises if the secret is still describable."""
    try:
        got = sm.describe_secret(SecretId=secret_id)
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"DescribeSecret({secret_id!r}) succeeded and returned {got!r}")


def _secret_gone(sm, secret_id: str) -> bool:
    """True once DescribeSecret stops finding the secret; a force-delete purges asynchronously."""
    try:
        sm.describe_secret(SecretId=secret_id)
        return False
    except ClientError as exc:
        return exc.response["Error"]["Code"] == "ResourceNotFoundException"


def _delete_stack(cfn, stack_name: str) -> None:
    """Delete the stack if it still exists and wait; raises if it does not finish deleting."""
    status = _stack_status(cfn, stack_name)
    if status in (None, "DELETE_COMPLETE"):
        return
    cfn.delete_stack(StackName=stack_name)
    _wait_gone(cfn, stack_name)


def _force_delete_secret(sm, secret_id: str) -> None:
    """A Retain secret outlives its stack, so the check owns its deletion."""
    try:
        sm.delete_secret(SecretId=secret_id, ForceDeleteWithoutRecovery=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
