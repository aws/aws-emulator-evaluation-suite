"""deploy-generate-secret-string-is-write-only-and-served-as-the-generated-value."""
from __future__ import annotations

import json
import string
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-generate-secret-string-is-write-only-and-served-as-the-generated-value"
GROUP = "deploy"
SERVICES = ["cloudformation", "secretsmanager"]

_LOGICAL = "Generated"
_LENGTH = 30
_EXCLUDED = "\"'@/\\"
_DESCRIPTION = "sim2real generated credential"
_DONE = {
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED",
}


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _template(secret_name: str) -> str:
    return json.dumps({
        "Resources": {
            _LOGICAL: {
                "Type": "AWS::SecretsManager::Secret",
                "Properties": {
                    "Name": secret_name,
                    "Description": _DESCRIPTION,
                    "GenerateSecretString": {
                        "SecretStringTemplate": json.dumps({"role": "reader"}),
                        "GenerateStringKey": "password",
                        "PasswordLength": _LENGTH,
                        "ExcludeCharacters": _EXCLUDED,
                        "RequireEachIncludedType": True,
                    },
                    "Tags": [{"Key": "sim2real", "Value": CHECK}],
                },
            }
        }
    })


def _settled(cf, stack_id: str, budget_s: float = 300.0) -> dict:
    """Poll the stack until it reaches a terminal status (never an in-progress or review one)."""
    deadline = time.monotonic() + budget_s
    while True:
        stack = cf.describe_stacks(StackName=stack_id)["Stacks"][0]
        if stack["StackStatus"] in _DONE:
            return stack
        if time.monotonic() > deadline:
            raise AssertionError(f"stack still {stack['StackStatus']!r} after {budget_s:.0f}s")
        time.sleep(3)


def _drop_stack(cf, stack_id: str) -> None:
    cf.delete_stack(StackName=stack_id)
    status = _settled(cf, stack_id)["StackStatus"]
    if status != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete ended in {status!r}")


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:data-plane", "concern:representation",
      "dp:api", "plane:data", "plane:control")
def run(ctx) -> None:
    """A stack secret built from GenerateSecretString serves a value obeying its template, length
    and exclusions, and the resource read that drift detection makes omits the write-only property.
    """
    cf = ctx.client("cloudformation")
    sm = ctx.client("secretsmanager")
    secret_name = ctx.unique_name("sim2real-cfngen-secret-")

    # Runs after the stack delete: a secret the stack left behind is removed for good.
    ctx.on_cleanup(_teardown(
        lambda: sm.delete_secret(SecretId=secret_name, ForceDeleteWithoutRecovery=True),
        "ResourceNotFoundException",
    ))
    stack_id = cf.create_stack(
        StackName=ctx.unique_name("sim2real-cfngen-"),
        TemplateBody=_template(secret_name),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["StackId"]
    ctx.on_cleanup(lambda: _drop_stack(cf, stack_id))
    stack = _settled(cf, stack_id)
    assert stack["StackStatus"] == "CREATE_COMPLETE", f"the stack ended {stack['StackStatus']!r}"

    described = sm.describe_secret(SecretId=secret_name)
    physical = cf.describe_stack_resource(
        StackName=stack_id, LogicalResourceId=_LOGICAL)["StackResourceDetail"]["PhysicalResourceId"]
    assert physical == described["ARN"], "the stack resource's physical id is not the secret's ARN"
    assert described["Description"] == _DESCRIPTION, (
        f"the deployed secret's description is {described.get('Description')!r}"
    )

    value = json.loads(sm.get_secret_value(SecretId=secret_name)["SecretString"])
    assert sorted(value) == ["password", "role"], f"the generated document has keys {sorted(value)!r}"
    assert value["role"] == "reader", f"the template's own key came back as {value['role']!r}"
    password = value["password"]
    assert len(password) == _LENGTH, f"the generated password has {len(password)} characters, not {_LENGTH}"
    leaked = sorted(set(password) & set(_EXCLUDED))
    assert not leaked, f"the generated password holds excluded characters {leaked!r}"
    kinds = {
        "lowercase": any(c in string.ascii_lowercase for c in password),
        "uppercase": any(c in string.ascii_uppercase for c in password),
        "digit": any(c in string.digits for c in password),
        "punctuation": any(c in string.punctuation for c in password),
    }
    assert all(kinds.values()), f"RequireEachIncludedType was not honoured: {kinds!r}"

    drift = cf.detect_stack_resource_drift(
        StackName=stack_id, LogicalResourceId=_LOGICAL)["StackResourceDrift"]
    assert drift["StackResourceDriftStatus"] == "IN_SYNC", (
        f"an untouched generated secret reported drift {drift['StackResourceDriftStatus']!r}: "
        f"{drift.get('PropertyDifferences')!r}"
    )
    actual = json.loads(drift["ActualProperties"])
    expected = json.loads(drift["ExpectedProperties"])
    for label, props in (("actual", actual), ("expected", expected)):
        assert "GenerateSecretString" not in props and "SecretString" not in props, (
            f"the {label} properties of the read expose a write-only property: {sorted(props)!r}"
        )
        assert (props.get("Name"), props.get("Description")) == (secret_name, _DESCRIPTION), (
            f"the {label} properties of the read lost the readable ones: {sorted(props)!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
