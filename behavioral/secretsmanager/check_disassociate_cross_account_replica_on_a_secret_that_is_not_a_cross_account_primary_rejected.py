"""disassociate-cross-account-replica-on-a-secret-that-is-not-a-cross-account-primary-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "disassociate-cross-account-replica-on-a-secret-that-is-not-a-cross-account-primary-rejected"
GROUP = "cross-account-replication"
SERVICES = ["secretsmanager"]

_NOT_PRIMARY = "Current secret is not a cross-account primary secret."
_MISSING = "Secrets Manager can't find the specified secret."


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an accepted call raises naming the response."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {got!r}")


def _force_delete(sm, arn: str) -> None:
    try:
        sm.delete_secret(SecretId=arn, ForceDeleteWithoutRecovery=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DisassociateCrossAccountReplica on a standalone secret is refused as not a cross-account
    primary, a missing primary is not found, and neither secret is scheduled for deletion or changed.

    Reference: https://docs.aws.amazon.com/secretsmanager/latest/apireference/API_DisassociateCrossAccountReplica.html
    """
    sm = ctx.client("secretsmanager")
    tag = [{"Key": "sim2real", "Value": CHECK}]
    primary = sm.create_secret(
        Name=ctx.unique_name("sim2real-xadis-p-"), SecretString="primary-side", Tags=tag)
    ctx.on_cleanup(lambda a=primary["ARN"]: _force_delete(sm, a))
    other = sm.create_secret(
        Name=ctx.unique_name("sim2real-xadis-o-"), SecretString="other-side", Tags=tag)
    ctx.on_cleanup(lambda a=other["ARN"]: _force_delete(sm, a))

    before = sm.describe_secret(SecretId=primary["ARN"])
    assert before["ARN"] == primary["ARN"], "DescribeSecret answered for a different secret"

    got = _refusal(lambda: sm.disassociate_cross_account_replica(
        SecretId=primary["ARN"], CrossAccountReplicaARN=other["ARN"]))
    assert got == ("InvalidRequestException", _NOT_PRIMARY), f"disassociating from a standalone gave {got!r}"

    missing = primary["Name"] + "-absent"
    not_found = _refusal(lambda: sm.disassociate_cross_account_replica(
        SecretId=missing, CrossAccountReplicaARN=other["ARN"]))
    assert not_found == ("ResourceNotFoundException", _MISSING), f"a missing primary gave {not_found!r}"

    for arn, value in ((primary["ARN"], "primary-side"), (other["ARN"], "other-side")):
        after = sm.describe_secret(SecretId=arn)
        assert "DeletedDate" not in after, (
            f"after the refusals a secret carried DeletedDate={after['DeletedDate']!r}"
        )
        read = sm.get_secret_value(SecretId=arn)["SecretString"]
        assert read == value, f"after the refusals a secret read {read!r}, expected {value!r}"

    deleted = sm.delete_secret(SecretId=primary["ARN"], RecoveryWindowInDays=7)
    assert deleted["ARN"] == primary["ARN"], "DeleteSecret answered for a different secret"
    scheduled = sm.describe_secret(SecretId=primary["ARN"])
    assert "DeletedDate" in scheduled, "a secret with no cross-account replicas was not scheduled"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
