"""validate-resource-policy-longer-than-20480-rejected."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "validate-resource-policy-longer-than-20480-rejected"
GROUP = "resource-policy-bounds"
SERVICES = ["secretsmanager"]

_POLICY_MAX = 20480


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
    """The ``(code, message)`` ``fn`` is refused with; a success raises, quoting the answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _padded_policy(account: str, length: int) -> str:
    """A policy granting this account read access, padded with JSON whitespace to ``length``."""
    body = json.dumps(
        {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Allow",
                    "Principal": {"AWS": f"arn:aws:iam::{account}:root"},
                    "Action": "secretsmanager:GetSecretValue",
                    "Resource": "*",
                }
            ],
        }
    )
    return body[:-1] + " " * (length - len(body)) + "}"


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A resource policy of exactly 20480 characters validates, while one character more is
    refused both by ValidateResourcePolicy and by PutResourcePolicy, which then attaches nothing.
    """
    sm = ctx.client("secretsmanager")
    name = ctx.unique_name("sim2real-policy-bound-")

    arn = sm.create_secret(
        Name=name,
        SecretString="policy-bound-value",
        Description="sim2real resource policy length bound",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["ARN"]
    ctx.on_cleanup(
        _teardown(
            lambda a=arn: sm.delete_secret(SecretId=a, ForceDeleteWithoutRecovery=True),
            "ResourceNotFoundException",
        )
    )

    at_limit = _padded_policy(ctx.account, _POLICY_MAX)
    assert len(at_limit) == _POLICY_MAX, f"built a policy of {len(at_limit)} characters"
    verdict = sm.validate_resource_policy(SecretId=arn, ResourcePolicy=at_limit)
    assert verdict["PolicyValidationPassed"] is True, (
        f"a {_POLICY_MAX}-character policy did not validate: {verdict.get('ValidationErrors')!r}"
    )

    over = _padded_policy(ctx.account, _POLICY_MAX + 1)
    expected = ("InvalidParameterException", "ResourcePolicy exceeds size limit.")
    got = _refusal(lambda: sm.validate_resource_policy(SecretId=arn, ResourcePolicy=over))
    assert got == expected, f"validating a {_POLICY_MAX + 1}-character policy gave {got!r}"

    got = _refusal(lambda: sm.put_resource_policy(SecretId=arn, ResourcePolicy=over))
    assert got == expected, f"attaching a {_POLICY_MAX + 1}-character policy gave {got!r}"

    attached = sm.get_resource_policy(SecretId=arn)
    assert "ResourcePolicy" not in attached, (
        f"a refused policy was attached anyway: {len(attached['ResourcePolicy'])} characters"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
