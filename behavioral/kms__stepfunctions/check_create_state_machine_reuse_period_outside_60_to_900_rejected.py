"""create-state-machine-reuse-period-outside-60-to-900-rejected."""
from __future__ import annotations

import json
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-state-machine-reuse-period-outside-60-to-900-rejected"
GROUP = "encryption-validation"
SERVICES = ["kms", "stepfunctions"]

_FLOW = {
    "Comment": "single pass state",
    "StartAt": "Hold",
    "States": {"Hold": {"Type": "Pass", "End": True}},
}

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Principal": {"Service": "states.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }
    ],
}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an acceptance raises, quoting the response."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was accepted instead of refused: {result!r}")


def _drop_machine(sfn, arn: str) -> None:
    try:
        sfn.delete_state_machine(stateMachineArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "StateMachineDoesNotExist":
            raise


def _await_deleting(sfn, arns: list[str]) -> None:
    """Wait until every machine is deleting or gone, so the key is scheduled after its users."""
    pending = list(arns)
    for attempt in range(10):
        still = []
        for arn in pending:
            try:
                status = sfn.describe_state_machine(stateMachineArn=arn)["status"]
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                    continue
                raise
            if status != "DELETING":
                still.append(arn)
        if not still:
            return
        pending = still
        time.sleep(min(2**attempt, 8))
    raise AssertionError(f"{len(pending)} state machine(s) never began deleting")


def _create(sfn, name: str, role_arn: str, encryption: dict) -> str:
    """CreateStateMachine, retried only while the new role's trust is not yet visible."""
    for attempt in range(8):
        try:
            return sfn.create_state_machine(
                name=name,
                definition=json.dumps(_FLOW),
                roleArn=role_arn,
                encryptionConfiguration=encryption,
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 7:
                raise
            time.sleep(2**attempt)
    raise AssertionError("unreachable")


def _listed_names(sfn) -> set[str]:
    return {
        m["name"]
        for page in sfn.get_paginator("list_state_machines").paginate()
        for m in page["stateMachines"]
    }


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:negative-classes",
    "concern:representation",
    "plane:control",
)
def run(ctx) -> None:
    """A customer-managed key's data-key reuse period is accepted at 60 and 900 seconds and
    refused at 59 and 901, and a refused create leaves no state machine behind.
    """
    kms = ctx.client("kms")
    iam = ctx.client("iam")
    sfn = ctx.client("stepfunctions")
    raw_sfn = ctx.client("stepfunctions", config=Config(parameter_validation=False))

    key_id = kms.create_key(
        Description="sim2real data-key reuse period bounds",
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]["KeyId"]
    ctx.on_cleanup(
        lambda k=key_id: kms.schedule_key_deletion(KeyId=k, PendingWindowInDays=7)
    )

    role_name = ctx.unique_name("sim2real-sfn-reuse-")
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(
        _teardown(lambda r=role_name: iam.delete_role(RoleName=r), "NoSuchEntity")
    )

    def cmk(period: int) -> dict:
        return {
            "type": "CUSTOMER_MANAGED_KMS_KEY",
            "kmsKeyId": key_id,
            "kmsDataKeyReusePeriodSeconds": period,
        }

    created: list[str] = []
    ctx.on_cleanup(lambda: _await_deleting(sfn, created))
    low_arn = _create(sfn, ctx.unique_name("sim2real-reuse-60-"), role_arn, cmk(60))
    created.append(low_arn)
    ctx.on_cleanup(lambda a=low_arn: _drop_machine(sfn, a))
    high_arn = _create(sfn, ctx.unique_name("sim2real-reuse-900-"), role_arn, cmk(900))
    created.append(high_arn)
    ctx.on_cleanup(lambda a=high_arn: _drop_machine(sfn, a))

    for arn, period in ((low_arn, 60), (high_arn, 900)):
        stored = sfn.describe_state_machine(stateMachineArn=arn)["encryptionConfiguration"]
        assert stored.get("kmsDataKeyReusePeriodSeconds") == period, (
            f"a machine created with reuse period {period} describes {stored!r}"
        )
        assert stored.get("type") == "CUSTOMER_MANAGED_KMS_KEY", (
            f"a machine created with a customer key describes encryption {stored!r}"
        )

    refused_names = []
    for period, bound in ((59, "greater than or equal to 60"), (901, "less than or equal to 900")):
        name = ctx.unique_name(f"sim2real-reuse-{period}-")
        refused_names.append(name)
        got = _refusal(
            lambda n=name, p=period: raw_sfn.create_state_machine(
                name=n,
                definition=json.dumps(_FLOW),
                roleArn=role_arn,
                encryptionConfiguration=cmk(p),
                tags=[{"key": "sim2real", "value": CHECK}],
            )
        )
        expected = (
            "ValidationException",
            f"1 validation error detected: Value '{period}' at "
            "'encryptionConfiguration.kmsDataKeyReusePeriodSeconds' failed to satisfy "
            f"constraint: Member must have value {bound}",
        )
        assert got == expected, f"reuse period {period} was refused with {got!r}, expected {expected!r}"

    listed = _listed_names(sfn)
    leaked = [n for n in refused_names if n in listed]
    assert leaked == [], f"a refused create still left state machine(s) {leaked!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
