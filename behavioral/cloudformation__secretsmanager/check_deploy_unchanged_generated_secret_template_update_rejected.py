"""deploy-unchanged-generated-secret-template-update-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-unchanged-generated-secret-template-update-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "secretsmanager"]

_SETTLED = {
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE", "UPDATE_ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED",
}


def _body(secret_name: str, length: int) -> str:
    """A one-secret template whose value Secrets Manager generates at ``length`` characters."""
    secret = {
        "Type": "AWS::SecretsManager::Secret",
        "Properties": {
            "Name": secret_name,
            "GenerateSecretString": {"PasswordLength": length, "ExcludePunctuation": True},
            "Tags": [{"Key": "sim2real", "Value": CHECK}],
        },
    }
    return json.dumps({"Resources": {"Credential": secret}})


def _rejection(call):
    """``(code, message)`` the call is refused with; returning normally fails the check."""
    try:
        reply = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call returned {reply!r}")


def _guarded(undo, *gone: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return run_undo


def _until_settled(cf, stack_id: str, limit_s: float = 300.0) -> str:
    """The stack's status once it is terminal; review and in-progress states keep polling."""
    give_up = time.monotonic() + limit_s
    while True:
        status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status in _SETTLED:
            return status
        if time.monotonic() > give_up:
            raise AssertionError(f"stack stuck in {status!r} for {limit_s:.0f}s")
        time.sleep(3)


def _remove_stack(cf, stack_id: str) -> None:
    cf.delete_stack(StackName=stack_id)
    final = _until_settled(cf, stack_id)
    if final != "DELETE_COMPLETE":
        raise AssertionError(f"deleting the stack ended in {final!r}")


def _versions(sm, secret_name: str) -> dict:
    return {vid: sorted(stages) for vid, stages in
            sm.describe_secret(SecretId=secret_name)["VersionIdsToStages"].items()}


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes", "concern:data-plane",
      "dp:api", "plane:data", "plane:control")
def run(ctx) -> None:
    """UpdateStack with the identical template is refused as having no updates and leaves the
    generated secret's value and versions untouched; changing only PasswordLength regenerates it.
    """
    cf = ctx.client("cloudformation")
    sm = ctx.client("secretsmanager")
    secret_name = ctx.unique_name("sim2real-cfnnoop-secret-")

    # Registered first so it runs after the stack delete, removing any secret left behind.
    ctx.on_cleanup(_guarded(
        lambda: sm.delete_secret(SecretId=secret_name, ForceDeleteWithoutRecovery=True),
        "ResourceNotFoundException",
    ))
    original = _body(secret_name, 24)
    stack_id = cf.create_stack(
        StackName=ctx.unique_name("sim2real-cfnnoop-"), TemplateBody=original,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["StackId"]
    ctx.on_cleanup(lambda: _remove_stack(cf, stack_id))
    created = _until_settled(cf, stack_id)
    assert created == "CREATE_COMPLETE", f"the stack create ended in {created!r}"

    before_value = sm.get_secret_value(SecretId=secret_name)["SecretString"]
    assert len(before_value) == 24 and before_value.isalnum(), (
        f"the generated value has {len(before_value)} characters, alphanumeric: {before_value.isalnum()}"
    )
    before_versions = _versions(sm, secret_name)
    assert sorted(before_versions.values()) == [["AWSCURRENT"]], (
        f"a freshly generated secret must hold one AWSCURRENT version, got {sorted(before_versions.values())!r}"
    )

    refusal = _rejection(lambda: cf.update_stack(StackName=stack_id, TemplateBody=original))
    assert refusal == ("ValidationError", "No updates are to be performed."), (
        f"an identical-template update gave {refusal!r}"
    )
    status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
    assert status == "CREATE_COMPLETE", f"the refused update moved the stack to {status!r}"
    after_value = sm.get_secret_value(SecretId=secret_name)["SecretString"]
    assert after_value == before_value, "the refused update changed the secret's value"
    assert _versions(sm, secret_name) == before_versions, "the refused update changed the secret's versions"

    # Legal neighbour: the same template with only the write-only generator changed is accepted.
    cf.update_stack(StackName=stack_id, TemplateBody=_body(secret_name, 40))
    updated = _until_settled(cf, stack_id)
    assert updated == "UPDATE_COMPLETE", f"changing PasswordLength ended the update in {updated!r}"
    # The changed generator yields a new current value; the original is kept as AWSPREVIOUS.
    regenerated = sm.get_secret_value(SecretId=secret_name)["SecretString"]
    assert len(regenerated) == 40 and regenerated.isalnum(), (
        f"after the update the value has {len(regenerated)} characters, alphanumeric: {regenerated.isalnum()}"
    )
    assert regenerated != before_value, "changing PasswordLength must generate a new value"
    (original_id,) = before_versions
    after_versions = _versions(sm, secret_name)
    assert after_versions.get(original_id) == ["AWSPREVIOUS"] and sorted(after_versions.values()) == [
        ["AWSCURRENT"], ["AWSPREVIOUS"]], (
        f"the update must leave the original version AWSPREVIOUS beside one new AWSCURRENT; "
        f"stages are {sorted(after_versions.values())!r}, original kept: {original_id in after_versions}"
    )
    previous = sm.get_secret_value(SecretId=secret_name, VersionStage="AWSPREVIOUS")["SecretString"]
    assert previous == before_value, "AWSPREVIOUS no longer serves the originally generated value"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
