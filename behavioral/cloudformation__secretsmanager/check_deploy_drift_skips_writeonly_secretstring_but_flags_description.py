"""deploy-drift-skips-writeonly-secretstring-but-flags-description."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-drift-skips-writeonly-secretstring-but-flags-description"
GROUP = "deploy"
SERVICES = ["cloudformation", "secretsmanager"]

_TEMPLATED_VALUE = "value-as-templated"
_TEMPLATED_DESCRIPTION = "described by the template"


def _stack_settled(cfn, stack_id: str, limit_s: float = 600.0) -> str:
    """Wait for a status ending in _COMPLETE or _FAILED and return it."""
    end = time.monotonic() + limit_s
    while True:
        status = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status.endswith("_COMPLETE") or status.endswith("_FAILED"):
            return status
        if time.monotonic() > end:
            raise AssertionError(f"stack sat at {status!r} for {limit_s:.0f}s")
        time.sleep(3)


def _delete_stack(cfn, stack_id: str) -> None:
    cfn.delete_stack(StackName=stack_id)
    final = _stack_settled(cfn, stack_id)
    if final != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete ended {final!r}")


def _delete_secret(sm, name: str) -> None:
    try:
        sm.delete_secret(SecretId=name, ForceDeleteWithoutRecovery=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _drift(cfn, stack_id: str) -> dict:
    return cfn.detect_stack_resource_drift(StackName=stack_id, LogicalResourceId="Box")[
        "StackResourceDrift"
    ]


def _poll_drift(cfn, stack_id: str, want: str, limit_s: float = 60.0) -> dict:
    """Detect drift until its status is ``want``; out-of-band writes may take a moment to show."""
    end = time.monotonic() + limit_s
    while True:
        drift = _drift(cfn, stack_id)
        if drift["StackResourceDriftStatus"] == want or time.monotonic() > end:
            return drift
        time.sleep(5)


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Drift detection never compares the write-only SecretString: an out-of-band value change
    leaves the secret IN_SYNC with SecretString in neither property set, while an out-of-band
    Description change reports MODIFIED on /Description with both values.
    """
    cfn = ctx.client("cloudformation")
    sm = ctx.client("secretsmanager")
    secret_name = ctx.unique_name("sim2real-xsvc-drift-")
    stack_name = ctx.unique_name("sim2real-xsvc-drift-")
    body = json.dumps({
        "Resources": {
            "Box": {
                "Type": "AWS::SecretsManager::Secret",
                "Properties": {
                    "Name": secret_name,
                    "Description": _TEMPLATED_DESCRIPTION,
                    "SecretString": _TEMPLATED_VALUE,
                },
            }
        }
    })

    ctx.on_cleanup(lambda: _delete_secret(sm, secret_name))
    stack_id = cfn.create_stack(
        StackName=stack_name, TemplateBody=body, Tags=[{"Key": "sim2real", "Value": CHECK}]
    )["StackId"]
    ctx.on_cleanup(lambda: _delete_stack(cfn, stack_id))
    status = _stack_settled(cfn, stack_id)
    assert status == "CREATE_COMPLETE", f"stack create ended {status!r}"

    baseline = _drift(cfn, stack_id)
    assert baseline["StackResourceDriftStatus"] == "IN_SYNC", (
        f"freshly deployed secret reports {baseline['StackResourceDriftStatus']!r}"
    )

    out_of_band = "value-written-outside-the-stack"
    sm.put_secret_value(SecretId=secret_name, SecretString=out_of_band)
    stop = time.monotonic() + 60
    while sm.get_secret_value(SecretId=secret_name)["SecretString"] != out_of_band:
        assert time.monotonic() < stop, "the out-of-band value never became current"
        time.sleep(3)

    after_value = _drift(cfn, stack_id)
    assert after_value["StackResourceDriftStatus"] == "IN_SYNC", (
        f"a changed SecretString made drift report {after_value['StackResourceDriftStatus']!r}"
    )
    assert after_value.get("PropertyDifferences", []) == [], (
        f"SecretString change produced differences {after_value['PropertyDifferences']!r}"
    )
    expected = json.loads(after_value["ExpectedProperties"])
    actual = json.loads(after_value["ActualProperties"])
    assert "SecretString" not in expected and "SecretString" not in actual, (
        f"SecretString appears in drift properties: expected={sorted(expected)!r} actual={sorted(actual)!r}"
    )
    assert expected.get("Description") == _TEMPLATED_DESCRIPTION, (
        f"expected properties carry Description {expected.get('Description')!r}"
    )

    changed = "described outside the stack"
    sm.update_secret(SecretId=secret_name, Description=changed)
    after_desc = _poll_drift(cfn, stack_id, "MODIFIED")
    assert after_desc["StackResourceDriftStatus"] == "MODIFIED", (
        f"a changed Description made drift report {after_desc['StackResourceDriftStatus']!r}"
    )
    diffs = [
        (d["PropertyPath"], d["ExpectedValue"], d["ActualValue"], d["DifferenceType"])
        for d in after_desc["PropertyDifferences"]
    ]
    assert diffs == [("/Description", _TEMPLATED_DESCRIPTION, changed, "NOT_EQUAL")], (
        f"drift differences were {diffs!r}"
    )
    assert sm.get_secret_value(SecretId=secret_name)["SecretString"] == out_of_band, (
        "the out-of-band value is no longer current"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
