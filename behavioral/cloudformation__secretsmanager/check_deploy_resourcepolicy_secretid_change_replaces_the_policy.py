"""deploy-resourcepolicy-secretid-change-replaces-the-policy."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-resourcepolicy-secretid-change-replaces-the-policy"
GROUP = "deploy"
SERVICES = ["cloudformation", "secretsmanager"]


def _await_stack(cfn, stack_id: str, limit_s: float = 600.0) -> str:
    """The stack's status once it ends in _COMPLETE or _FAILED (never an in-progress state)."""
    stop = time.monotonic() + limit_s
    while True:
        status = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status.endswith("_COMPLETE") or status.endswith("_FAILED"):
            return status
        if time.monotonic() > stop:
            raise AssertionError(f"stack stayed {status!r} for {limit_s:.0f}s")
        time.sleep(3)


def _await_change_set(cfn, change_set_id: str, limit_s: float = 300.0) -> dict:
    """The change set once it is CREATE_COMPLETE; a FAILED change set raises with its status."""
    stop = time.monotonic() + limit_s
    while True:
        cs = cfn.describe_change_set(ChangeSetName=change_set_id)
        if cs["Status"] == "CREATE_COMPLETE":
            return cs
        if cs["Status"] == "FAILED" or time.monotonic() > stop:
            raise AssertionError(f"change set ended {cs['Status']!r}")
        time.sleep(3)


def _drop_stack(cfn, stack_id: str) -> None:
    cfn.delete_stack(StackName=stack_id)
    final = _await_stack(cfn, stack_id)
    if final != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete ended {final!r}")


def _purge_secret(sm, name: str) -> None:
    try:
        sm.delete_secret(SecretId=name, ForceDeleteWithoutRecovery=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _template(first: str, second: str, governed: str, action: str) -> str:
    return json.dumps({
        "Resources": {
            "First": {
                "Type": "AWS::SecretsManager::Secret",
                "Properties": {"Name": first, "SecretString": "first-text"},
            },
            "Second": {
                "Type": "AWS::SecretsManager::Secret",
                "Properties": {"Name": second, "SecretString": "second-text"},
            },
            "Guard": {
                "Type": "AWS::SecretsManager::ResourcePolicy",
                "Properties": {
                    "SecretId": {"Ref": governed},
                    "ResourcePolicy": {
                        "Version": "2012-10-17",
                        "Statement": [{
                            "Sid": "OwnerOnly",
                            "Effect": "Allow",
                            "Principal": {"AWS": {"Fn::Sub": "arn:${AWS::Partition}:iam::${AWS::AccountId}:root"}},
                            "Action": action,
                            "Resource": "*",
                        }],
                    },
                },
            },
        },
    })


def _guard_change(cfn, stack_id: str, body: str, label: str) -> dict:
    """Create an UPDATE change set for ``body`` and return the ResourceChange of ``Guard``."""
    cs_id = cfn.create_change_set(
        StackName=stack_id, ChangeSetName=label, ChangeSetType="UPDATE", TemplateBody=body,
    )["Id"]
    cs = _await_change_set(cfn, cs_id)
    changes = [c["ResourceChange"] for c in cs["Changes"]
               if c["ResourceChange"]["LogicalResourceId"] == "Guard"]
    assert len(changes) == 1, f"change set {label!r} holds {len(changes)} changes to Guard"
    return {"id": cs_id, **changes[0]}


def _policy_actions(sm, secret: str) -> list:
    """The Action of every statement the secret's resource policy serves; [] when it has none."""
    raw = sm.get_resource_policy(SecretId=secret).get("ResourcePolicy")
    if raw is None:
        return []
    return [s["Action"] for s in json.loads(raw)["Statement"]]


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """SecretId is create-only on AWS::SecretsManager::ResourcePolicy: a change set editing only the
    document modifies it in place, one retargeting SecretId replaces it, and executing that moves
    the policy from the first secret to the second.
    """
    cfn = ctx.client("cloudformation")
    sm = ctx.client("secretsmanager")
    first = ctx.unique_name("sim2real-xsvc-rprep-a-")
    second = ctx.unique_name("sim2real-xsvc-rprep-b-")
    stack_name = ctx.unique_name("sim2real-xsvc-rprep-")
    read = "secretsmanager:GetSecretValue"
    describe = "secretsmanager:DescribeSecret"

    ctx.on_cleanup(lambda: _purge_secret(sm, first))
    ctx.on_cleanup(lambda: _purge_secret(sm, second))
    stack_id = cfn.create_stack(
        StackName=stack_name,
        TemplateBody=_template(first, second, "First", read),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["StackId"]
    ctx.on_cleanup(lambda: _drop_stack(cfn, stack_id))
    status = _await_stack(cfn, stack_id)
    assert status == "CREATE_COMPLETE", f"stack create ended {status!r}"

    first_arn = sm.describe_secret(SecretId=first)["ARN"]
    second_arn = sm.describe_secret(SecretId=second)["ARN"]
    assert _policy_actions(sm, first_arn) == [read], "first secret does not serve the templated policy"
    assert _policy_actions(sm, second_arn) == [], "second secret carries a policy it was never given"

    in_place = _guard_change(cfn, stack_id, _template(first, second, "First", describe), "doc-only")
    assert (in_place["Action"], in_place["Replacement"]) == ("Modify", "False"), (
        f"editing only ResourcePolicy planned {in_place['Action']!r}/{in_place['Replacement']!r}"
    )
    cfn.delete_change_set(ChangeSetName=in_place["id"])

    moved = _guard_change(cfn, stack_id, _template(first, second, "Second", read), "retarget")
    assert (moved["Action"], moved["Replacement"]) == ("Modify", "True"), (
        f"retargeting SecretId planned {moved['Action']!r}/{moved['Replacement']!r}, expected Modify/True"
    )
    secret_id_details = [d for d in moved["Details"] if d["Target"].get("Name") == "SecretId"]
    assert [d["Target"]["RequiresRecreation"] for d in secret_id_details] == ["Always"], (
        f"SecretId detail recreation flags: {[d['Target'] for d in secret_id_details]!r}"
    )

    cfn.execute_change_set(ChangeSetName=moved["id"])
    status = _await_stack(cfn, stack_id)
    assert status == "UPDATE_COMPLETE", f"executing the retarget ended {status!r}"

    physical = cfn.describe_stack_resource(StackName=stack_id, LogicalResourceId="Guard")
    assert physical["StackResourceDetail"]["PhysicalResourceId"] == second_arn, (
        "after replacement the policy's physical id is not the second secret's ARN"
    )
    # Policy reads are polled: a read just after the stack settles may still show the old state.
    stop = time.monotonic() + 60
    while True:
        seen = (_policy_actions(sm, second_arn), _policy_actions(sm, first_arn))
        if seen == ([read], []) or time.monotonic() > stop:
            break
        time.sleep(3)
    assert seen[0] == [read], f"second secret serves actions {seen[0]!r}, expected the moved policy"
    assert seen[1] == [], (
        f"first secret still serves actions {seen[1]!r}; replacement must delete the old policy"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
