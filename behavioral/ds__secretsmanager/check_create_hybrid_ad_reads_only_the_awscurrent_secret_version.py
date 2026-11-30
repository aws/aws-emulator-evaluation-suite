"""create-hybrid-ad-reads-only-the-awscurrent-secret-version."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-hybrid-ad-reads-only-the-awscurrent-secret-version"
GROUP = "hybrid-directory-secret"
SERVICES = ["ds", "secretsmanager"]

_UNKNOWN_ASSESSMENT = "da-3b8e05f1d2c97a6e40"
_ARN_PATTERN = r"^arn:aws:secretsmanager:[a-z0-9-]+:\d{12}:secret:[a-zA-Z0-9/_+=.@-]+-[a-zA-Z0-9]{6}$"
_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
_RID_SUFFIX = re.compile(r" : RequestId: [0-9a-f-]{36}$")
_GOOD = {"customerAdAdminDomainUsername": "stagejoin",
         "customerAdAdminDomainPassword": "Staged-Placeholder-31&"}


def _delete_now(sm, arn):
    def undo() -> None:
        try:
            sm.delete_secret(SecretId=arn, ForceDeleteWithoutRecovery=True)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
    return undo


def _hybrid_answer(ds, arn):
    """CreateHybridAD's refusal (code, message without its request id); an acceptance raises."""
    try:
        res = ds.create_hybrid_ad(SecretArn=arn, AssessmentId=_UNKNOWN_ASSESSMENT)
    except ClientError as exc:
        return (exc.response["Error"]["Code"],
                _RID_SUFFIX.sub("", exc.response["Error"].get("Message", "")))
    if res.get("DirectoryId"):
        ds.delete_directory(DirectoryId=res["DirectoryId"])
    raise AssertionError(f"CreateHybridAD accepted an unknown assessment: {res!r}")


def _converge(read, ready, what):
    """Re-read until ``ready(value)`` holds, at most 30 reads 2 s apart; raises naming the last."""
    value = read()
    for _ in range(29):
        if ready(value):
            return value
        time.sleep(2)
        value = read()
    if ready(value):
        return value
    raise AssertionError(f"{what} never converged; last read {value!r}")


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """CreateHybridAD validates the AWSCURRENT version of its secret: valid credentials staged
    only as AWSPENDING do not count until UpdateSecretVersionStage makes them current.

    Reference: https://docs.aws.amazon.com/directoryservice/latest/devguide/API_CreateHybridAD.html
    Reference: https://docs.aws.amazon.com/secretsmanager/latest/userguide/whats-in-a-secret.html
    """
    sm = ctx.client("secretsmanager")
    ds = ctx.client("ds")
    name = ctx.unique_name("sim2real-xsvc-hybstage-")
    made = sm.create_secret(
        Name=name,
        SecretString=json.dumps({"login": "stagejoin", "secret": "Staged-Placeholder-31&"}),
        Tags=[{"Key": "sim2real", "Value": name}],
    )
    arn, first = made["ARN"], made["VersionId"]
    ctx.on_cleanup(_delete_now(sm, arn))
    assert re.fullmatch(_ARN_PATTERN, arn), "CreateSecret returned an ARN not of the secret form"
    assert arn.split(":secret:")[1][: -len("-XXXXXX")] == name, "the ARN does not carry the name"
    assert re.fullmatch(_UUID, first), "CreateSecret returned a VersionId that is not a UUID"

    second = sm.put_secret_value(
        SecretId=arn, SecretString=json.dumps(_GOOD), VersionStages=["AWSPENDING"]
    )["VersionId"]
    assert re.fullmatch(_UUID, second), "PutSecretValue returned a VersionId that is not a UUID"
    assert second != first, "PutSecretValue reused the first VersionId"
    pending = _converge(
        lambda: sm.get_secret_value(SecretId=arn, VersionStage="AWSPENDING"),
        lambda r: r["VersionId"] == second, "the AWSPENDING label",
    )
    assert json.loads(pending["SecretString"]) == _GOOD, "AWSPENDING does not hold the staged keys"
    stages = _converge(
        lambda: sm.describe_secret(SecretId=arn)["VersionIdsToStages"],
        lambda v: second in v, "the staged version in VersionIdsToStages",
    )
    assert stages.get(first) == ["AWSCURRENT"], f"first version stages are {stages.get(first)!r}"
    assert stages[second] == ["AWSPENDING"], f"staged version stages are {stages[second]!r}"

    mismatch = (
        "Unable to retrieve the secret due to a mismatched secret key. We require "
        "'customerAdAdminDomainUsername' and 'customerAdAdminDomainPassword' to be set as the "
        "secret key."
    )
    code, message = _hybrid_answer(ds, arn)
    assert (code, message) == ("ClientException", mismatch), (
        f"with valid keys only in AWSPENDING CreateHybridAD answered {(code, message)!r}"
    )

    sm.update_secret_version_stage(
        SecretId=arn, VersionStage="AWSCURRENT", MoveToVersionId=second, RemoveFromVersionId=first
    )
    _converge(lambda: sm.get_secret_value(SecretId=arn)["VersionId"],
              lambda v: v == second, "AWSCURRENT moving to the staged version")

    code, message = _converge(
        lambda: _hybrid_answer(ds, arn), lambda a: a[0] == "EntityDoesNotExistException",
        "CreateHybridAD reading the promoted version",
    )
    assert (code, message) == (
        "EntityDoesNotExistException",
        f"Assessment Id {_UNKNOWN_ASSESSMENT} does not exist.",
    ), f"after promoting the staged version CreateHybridAD answered {(code, message)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
