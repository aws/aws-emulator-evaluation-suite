"""create-hybrid-ad-secret-missing-password-key-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-hybrid-ad-secret-missing-password-key-rejected"
GROUP = "hybrid-directory-secret"
SERVICES = ["ds", "secretsmanager"]

# Matches the AssessmentId pattern but names no assessment, so the call never builds anything.
_PHANTOM_ASSESSMENT = "da-0c4be71f9a2d58e630"
_ARN_PATTERN = r"^arn:aws:secretsmanager:[a-z0-9-]+:\d{12}:secret:[a-zA-Z0-9/_+=.@-]+-[a-zA-Z0-9]{6}$"
_RID_SUFFIX = re.compile(r" : RequestId: [0-9a-f-]{36}$")


def _secret_teardown(sm, arn):
    def undo() -> None:
        try:
            sm.delete_secret(SecretId=arn, ForceDeleteWithoutRecovery=True)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
    return undo


def _create_hybrid_error(ds, arn):
    """CreateHybridAD's error as (code, message less its request id); raises if the call succeeds."""
    try:
        resp = ds.create_hybrid_ad(SecretArn=arn, AssessmentId=_PHANTOM_ASSESSMENT)
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], _RID_SUFFIX.sub("", err.get("Message", ""))
    if resp.get("DirectoryId"):
        ds.delete_directory(DirectoryId=resp["DirectoryId"])
    raise AssertionError(f"CreateHybridAD succeeded against a phantom assessment: {resp!r}")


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


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A hybrid directory secret holding the username key but no password key is refused as a
    null or empty credential; adding the password key lets the same secret through.

    Reference: https://docs.aws.amazon.com/directoryservice/latest/devguide/API_CreateHybridAD.html
    """
    sm = ctx.client("secretsmanager")
    ds = ctx.client("ds")
    name = ctx.unique_name("sim2real-xsvc-hybnopw-")

    arn = sm.create_secret(
        Name=name,
        SecretString=json.dumps({"customerAdAdminDomainUsername": "adjoiner"}),
        Tags=[{"Key": "sim2real", "Value": name}],
    )["ARN"]
    ctx.on_cleanup(_secret_teardown(sm, arn))
    assert re.fullmatch(_ARN_PATTERN, arn), "CreateSecret returned an ARN not of the secret form"
    assert arn.split(":secret:")[1][: -len("-XXXXXX")] == name, "the ARN does not carry the name"

    code, message = _create_hybrid_error(ds, arn)
    assert (code, message) == (
        "ClientException",
        "The secret key value for customerAdAdminDomainUsername  or customerAdAdminDomainPassword"
        " is null or empty.",
    ), f"a secret without the password key gave {(code, message)!r}"

    stored = json.loads(sm.get_secret_value(SecretId=arn)["SecretString"])
    assert stored == {"customerAdAdminDomainUsername": "adjoiner"}, (
        f"the refusal changed the stored secret to keys {sorted(stored)!r}"
    )

    sm.put_secret_value(
        SecretId=arn,
        SecretString=json.dumps({
            "customerAdAdminDomainUsername": "adjoiner",
            "customerAdAdminDomainPassword": "Placeholder-Value-77#",
        }),
    )
    code, message = _converge(
        lambda: _create_hybrid_error(ds, arn), lambda a: a[0] == "EntityDoesNotExistException",
        "CreateHybridAD reading the completed secret",
    )
    assert (code, message) == (
        "EntityDoesNotExistException",
        f"Assessment Id {_PHANTOM_ASSESSMENT} does not exist.",
    ), f"once the password key was added CreateHybridAD answered {(code, message)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
