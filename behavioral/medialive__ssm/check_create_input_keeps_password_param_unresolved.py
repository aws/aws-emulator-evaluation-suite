"""create-input-keeps-password-param-unresolved."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-input-keeps-password-param-unresolved"
GROUP = "pull-input-credentials"
SERVICES = ["medialive", "ssm"]


def _quiet_if_gone(undo, *codes):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return run_undo


def _remove_input(ml, input_id):
    """Delete a detached input and wait until MediaLive reports it DELETED or gone."""
    ml.delete_input(InputId=input_id)
    deadline = time.monotonic() + 40
    while True:
        try:
            state = ml.describe_input(InputId=input_id)["State"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NotFoundException":
                return
            raise
        if state == "DELETED":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"input still {state!r} 40 s after its delete")
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A pull input's PasswordParam may name a parameter that does not exist yet: it is accepted,
    read back as given beside one that exists, and no parameter is created under that name.

    Reference: https://docs.aws.amazon.com/medialive/latest/ug/requirements-for-EC2.html
    """
    ml, ssm = ctx.client("medialive"), ctx.client("ssm")
    existing = ctx.unique_name("sim2real-xsvc-pullpw-")
    ssm.put_parameter(Name=existing, Value="origin-password", Type="SecureString",
                      Tags=[{"Key": "sim2real", "Value": "pull-input-credentials"}])
    ctx.on_cleanup(_quiet_if_gone(lambda: ssm.delete_parameter(Name=existing),
                                  "ParameterNotFound"))
    pending = ctx.unique_name("sim2real-xsvc-pullpw-later-")

    sources = [
        {"Url": "https://example.com/origin/primary/index.m3u8", "Username": "puller",
         "PasswordParam": existing},
        {"Url": "https://example.com/origin/backup/index.m3u8", "Username": "puller",
         "PasswordParam": pending},
    ]
    created = ml.create_input(Name=ctx.unique_name("sim2real-xsvc-pullin-"), Type="URL_PULL",
                              Sources=sources, Tags={"sim2real": "pull-input-credentials"})
    input_id = created["Input"]["Id"]
    ctx.on_cleanup(lambda iid=input_id: _remove_input(ml, iid))
    assert re.fullmatch(r"[0-9]+", input_id), f"CreateInput returned an input id {input_id!r}"

    lookup = ssm.get_parameters(Names=[existing, pending], WithDecryption=False)
    assert lookup["InvalidParameters"] == [pending], (
        f"Parameter Store reports {lookup['InvalidParameters']!r} as missing; creating the input "
        "should neither read nor create the second source's parameter")
    assert [p["Name"] for p in lookup["Parameters"]] == [existing], (
        f"Parameter Store returned {[p['Name'] for p in lookup['Parameters']]!r}")

    described = ml.describe_input(InputId=input_id)
    assert described["Type"] == "URL_PULL", f"the input reads back as {described['Type']!r}"
    assert described["State"] == "DETACHED", (
        f"an input no channel uses reads back as {described['State']!r}")
    got = sorted((s["Url"], s["Username"], s["PasswordParam"]) for s in described["Sources"])
    want = sorted((s["Url"], s["Username"], s["PasswordParam"]) for s in sources)
    assert got == want, f"the input's sources read back as {got!r}, expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
