"""create-policy-kms-key-id-at-length-limit-reaches-the-key-lookup."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-policy-kms-key-id-at-length-limit-reaches-the-key-lookup"
GROUP = "validation"
SERVICES = ["resiliencehubv2"]

_FORMAT_REFUSAL = (
    "The request body has one or more fields that are not valid. "
    "Check the field formats in the API reference."
)


def _teardown(undo, *not_found: str):
    """Run ``undo()`` as a cleanup; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused_create(ctx, rh, **request) -> tuple[str, str]:
    """(code, message) of a CreatePolicy expected to be refused; a policy it creates is deleted."""
    try:
        result = rh.create_policy(**request)
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code", ""), err.get("Message", "")
    arn = result["policy"]["policyArn"]
    ctx.on_cleanup(_teardown(lambda: rh.delete_policy(policyArn=arn), "ResourceNotFoundException"))
    raise AssertionError(f"expected a refusal, but CreatePolicy succeeded: {result!r}")


def _policy_listed(ctx, rh, name: str) -> bool:
    """Whether ListPolicies, paged to its end, names ``name``."""
    token = None
    while True:
        page = rh.list_policies(**({"nextToken": token} if token else {}))
        if any(p["name"] == name for p in page.get("policySummaries", [])):
            return True
        token = page.get("nextToken")
        if not token:
            return False
        if (ctx.time_left() or 900.0) < 30:
            raise AssertionError("ListPolicies had more pages when the run budget ended")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A kmsKeyId of 2049 characters fails the field format check, while one of exactly 2048
    characters passes it and is refused by the key lookup as an invalid key id; neither request
    stores a policy, and the same name is then free for a policy without a key.
    """
    rh = ctx.client("resiliencehubv2")
    name = ctx.unique_name("sim2real-behav-rhkms-")
    slo = {"target": 99.95}

    over = "q" * 2049
    code, message = _refused_create(ctx, rh, name=name, availabilitySlo=slo, kmsKeyId=over)
    assert (code, message) == ("ValidationException", _FORMAT_REFUSAL), (
        f"a 2049-character kmsKeyId: {code!r}: {message!r}"
    )

    at_limit = "q" * 2048
    code, message = _refused_create(ctx, rh, name=name, availabilitySlo=slo, kmsKeyId=at_limit)
    # The key service's answer carries its own request id between these two fixed parts.
    head, tail = "KMS RequestId: ", f" - Invalid keyId '{at_limit}'"
    assert code == "ValidationException", f"a 2048-character kmsKeyId gave code {code!r}"
    assert message.startswith(head) and message.endswith(tail), (
        f"a 2048-character kmsKeyId was not refused by the key lookup: {message[:120]!r}"
        f" ... {message[-40:]!r} ({len(message)} characters)"
    )
    assert message != _FORMAT_REFUSAL, "the 2048-character kmsKeyId failed the format check"

    assert not _policy_listed(ctx, rh, name), "a refused CreatePolicy left a policy under the requested name"

    created = rh.create_policy(name=name, availabilitySlo=slo)["policy"]
    arn = created["policyArn"]
    ctx.on_cleanup(
        _teardown(lambda: rh.delete_policy(policyArn=arn), "ResourceNotFoundException")
    )
    stored = rh.get_policy(policyArn=arn)["policy"]
    assert stored["name"] == name, f"GetPolicy returned name {stored['name']!r}"
    assert "kmsKeyId" not in stored, f"a policy created without a key reports {stored.get('kmsKeyId')!r}"
    assert stored["availabilitySlo"] == slo, f"availabilitySlo read back as {stored['availabilitySlo']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
