"""detect-phi-outside-identity-policy-actions-denied."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "detect-phi-outside-identity-policy-actions-denied"
GROUP = "auth"
SERVICES = ["comprehendmedical", "iam"]

_NOTE = "John Smith was admitted with chest pain and given aspirin."


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the refusal ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _granted(fn, code: str, message: str | None):
    """``fn()`` once a new grant has propagated: retried, with backoff, only on that one refusal."""
    delay = 2.0
    for attempt in range(10):
        try:
            return fn()
        except ClientError as exc:
            err = exc.response["Error"]
            matches = err["Code"] == code and message in (None, err["Message"])
            if attempt == 9 or not matches:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 16.0)
    raise AssertionError("unreachable")


def _allow(actions: list[str]) -> str:
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": actions, "Resource": "*"}],
    })


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A session whose identity policy allows only DetectEntitiesV2 is refused DetectPHI with
    AccessDeniedException; once its identity policy also allows DetectPHI, the same call returns PHI.
    """
    iam = ctx.client("iam")
    sts = ctx.client("sts")

    role = ctx.unique_name("sim2real-xsvc-cmphi-")
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
                "Action": "sts:AssumeRole",
            }],
        }),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="entities-only",
                        PolicyDocument=_allow(["comprehendmedical:DetectEntitiesV2"]))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="entities-only"), "NoSuchEntity"))

    session = "chart-reader"
    # The new trust policy takes a moment to reach STS.
    creds = _granted(
        lambda: sts.assume_role(RoleArn=role_arn, RoleSessionName=session, DurationSeconds=900),
        "AccessDenied", None,
    )["Credentials"]
    medical = ctx.client("comprehendmedical", creds={
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"],
    })
    principal = f"arn:{role_arn.split(':')[1]}:sts::{ctx.account}:assumed-role/{role}/{session}"

    def denied(action: str) -> str:
        return (
            f"User: {principal} is not authorized to perform: comprehendmedical:{action} "
            f"because no identity-based policy allows the comprehendmedical:{action} action"
        )

    entities = _granted(lambda: medical.detect_entities_v2(Text=_NOTE),
                        "AccessDeniedException", denied("DetectEntitiesV2"))["Entities"]
    drugs = {e["Text"] for e in entities if e["Category"] == "MEDICATION"}
    assert "aspirin" in drugs, f"the allowed DetectEntitiesV2 found medications {drugs!r}"

    code, message = _refusal(lambda: medical.detect_phi(Text=_NOTE))
    assert code == "AccessDeniedException", f"DetectPHI outside the identity policy gave {code!r}"
    assert message == denied("DetectPHI"), f"the DetectPHI refusal read {message!r}"

    iam.put_role_policy(RoleName=role, PolicyName="phi-too",
                        PolicyDocument=_allow(["comprehendmedical:DetectPHI"]))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="phi-too"), "NoSuchEntity"))

    phi = _granted(lambda: medical.detect_phi(Text=_NOTE),
                   "AccessDeniedException", denied("DetectPHI"))["Entities"]
    names = [e for e in phi if e["Type"] == "NAME"]
    assert [_NOTE[e["BeginOffset"]:e["EndOffset"]] for e in names] == ["John Smith"], (
        f"DetectPHI under the widened policy found NAME entities {names!r}"
    )
    assert all(e["Category"] == "PROTECTED_HEALTH_INFORMATION" for e in phi), (
        f"DetectPHI returned a non-PHI category: {sorted({e['Category'] for e in phi})!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
