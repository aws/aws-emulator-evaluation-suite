"""parameter-store-reference-refuses-a-stage-selector-with-other-symbols."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'parameter-store-reference-refuses-a-stage-selector-with-other-symbols'
GROUP = 'reference'
SERVICES = ['secretsmanager', 'ssm']


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises, except on ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _secret(ctx, sm, name, **kwargs):
    """Create a secret and register its force-delete."""
    resp = sm.create_secret(Name=name, **kwargs)
    ctx.on_cleanup(_teardown(
        lambda arn=resp["ARN"]: sm.delete_secret(SecretId=arn, ForceDeleteWithoutRecovery=True),
        "ResourceNotFoundException",
    ))
    return resp


def _outcome(fn):
    try:
        return "OK", fn()["Parameter"]["Value"]
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")


_REF_SYNTAX = (
    "ValidationException",
    "Invalid parameter name. Please use correct syntax for referencing a version/label  "
    "<name>:<version/label>",
)


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A /aws/reference/secretsmanager selector fails once its staging-label segment itself
    contains a colon, which the selector's own "name:label" syntax cannot disambiguate; a label
    built from any other character, including one outside '.', '-', '_', still resolves.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/integration-ps-secretsmanager.html
    """
    sm, ssm = ctx.client("secretsmanager"), ctx.client("ssm")
    name = ctx.unique_name("sim2real-behav-refsel-")
    v1 = _secret(ctx, sm, name, SecretString="labelled-value")["VersionId"]
    sm.put_secret_value(SecretId=name, SecretString="current-value")
    sm.update_secret_version_stage(SecretId=name, VersionStage="ok.label-1_x", MoveToVersionId=v1)
    sm.update_secret_version_stage(SecretId=name, VersionStage="plus+label", MoveToVersionId=v1)
    sm.update_secret_version_stage(SecretId=name, VersionStage="colon:label", MoveToVersionId=v1)
    ref = f"/aws/reference/secretsmanager/{name}"

    good = _outcome(lambda: ssm.get_parameter(Name=ref + ":ok.label-1_x", WithDecryption=True))
    assert good == ("OK", "labelled-value"), f"a selector of letters, digits, '.', '-', '_' gave {good!r}"
    other_symbol = _outcome(lambda: ssm.get_parameter(Name=ref + ":plus+label", WithDecryption=True))
    assert other_symbol == ("OK", "labelled-value"), (
        f"a selector whose label holds '+' gave {other_symbol!r}"
    )
    bad = _outcome(lambda: ssm.get_parameter(Name=ref + ":colon:label", WithDecryption=True))
    assert bad == _REF_SYNTAX, f"a selector whose label holds ':' gave {bad!r}, expected {_REF_SYNTAX!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
