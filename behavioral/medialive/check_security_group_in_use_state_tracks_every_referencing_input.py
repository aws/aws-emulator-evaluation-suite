"""security-group-in-use-state-tracks-every-referencing-input."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "security-group-in-use-state-tracks-every-referencing-input"
GROUP = "cross-resource-state"
SERVICES = ["medialive"]


@tags("axis:happy-path", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A security group tracks every input that references it, not just the most recent one: it
    stays IN_USE and lists each one while any reference remains, and reverts to IDLE only once
    the last reference is gone.
    """
    ml = ctx.client("medialive")
    sg = _security_group(ctx, ["0.0.0.0/0"], tags={"sim2real": CHECK})

    first = _rtmp_input(ctx, sg["Id"], tags={"sim2real": CHECK})
    after_first = _poll(lambda: ml.describe_input_security_group(InputSecurityGroupId=sg["Id"]),
                         lambda d: d["Inputs"] == [first["Id"]], deadline_s=60,
                         what=f"group {sg['Id']} lists input {first['Id']}")
    assert after_first["State"] == "IN_USE", (
        f"a group referenced by one input should be IN_USE, got {after_first['State']!r}"
    )

    second = _rtmp_input(ctx, sg["Id"], tags={"sim2real": CHECK})
    after_second = _poll(lambda: ml.describe_input_security_group(InputSecurityGroupId=sg["Id"]),
                          lambda d: set(d["Inputs"]) == {first["Id"], second["Id"]}, deadline_s=60,
                          what=f"group {sg['Id']} lists both {first['Id']} and {second['Id']}")
    assert after_second["State"] == "IN_USE", (
        f"a group referenced by two inputs should be IN_USE, got {after_second['State']!r}"
    )

    ml.delete_input(InputId=first["Id"])
    partial = _poll(lambda: ml.describe_input_security_group(InputSecurityGroupId=sg["Id"]),
                     lambda d: d["Inputs"] == [second["Id"]], deadline_s=120,
                     what=f"group {sg['Id']} drops {first['Id']} but keeps {second['Id']}")
    assert partial["State"] == "IN_USE", (
        f"a group with one reference remaining should stay IN_USE, got {partial['State']!r}"
    )

    ml.delete_input(InputId=second["Id"])
    released = _poll(lambda: ml.describe_input_security_group(InputSecurityGroupId=sg["Id"]),
                      lambda d: d["Inputs"] == [], deadline_s=120,
                      what=f"group {sg['Id']} drops its last input {second['Id']}")
    assert released["State"] == "IDLE", (
        f"with no inputs left the group should be IDLE again, got {released['State']!r}"
    )


_TEARDOWN_DEADLINE_S = 300


def _poll(probe, done, *, deadline_s, interval_s=2.0, what="condition"):
    """probe() until done(result); return the result, or fail naming the last observation."""
    deadline = time.monotonic() + deadline_s
    while True:
        last = probe()
        if done(last):
            return last
        if time.monotonic() >= deadline:
            raise AssertionError(f"{what} not reached within {deadline_s}s; last saw {last!r}")
        time.sleep(interval_s)


def _delete_until_gone(what: str, delete, describe) -> None:
    """Delete, retrying ConflictException (a dependent is still being torn down) to a deadline,
    then wait until describe() reports DELETED. Returns only once the resource is gone or already
    not-found; any other failure raises so a broken teardown fails the check instead of leaking.
    """
    deadline = time.monotonic() + _TEARDOWN_DEADLINE_S
    while True:
        try:
            delete()
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NotFoundException":
                return
            if code != "ConflictException":
                raise
            if time.monotonic() >= deadline:
                raise AssertionError(f"{what}: still ConflictException after {_TEARDOWN_DEADLINE_S}s") from exc
        time.sleep(3)
    while True:
        try:
            if describe()["State"] == "DELETED":
                return
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NotFoundException":
                return
            raise
        if time.monotonic() >= deadline:
            raise AssertionError(f"{what} never reached DELETED within {_TEARDOWN_DEADLINE_S}s")
        time.sleep(2)


def _security_group(ctx, cidrs, tags=None) -> dict:
    ml = ctx.client("medialive")
    kwargs = {"WhitelistRules": [{"Cidr": c} for c in cidrs]}
    if tags:
        kwargs["Tags"] = tags
    sg = ml.create_input_security_group(**kwargs)["SecurityGroup"]
    ctx.on_cleanup(lambda: _delete_until_gone(
        f"input security group {sg['Id']}",
        lambda: ml.delete_input_security_group(InputSecurityGroupId=sg["Id"]),
        lambda: ml.describe_input_security_group(InputSecurityGroupId=sg["Id"])))
    return sg


def _track_input(ctx, inp: dict) -> dict:
    ml = ctx.client("medialive")
    ctx.on_cleanup(lambda: _delete_until_gone(
        f"input {inp['Id']}",
        lambda: ml.delete_input(InputId=inp["Id"]),
        lambda: ml.describe_input(InputId=inp["Id"])))
    return inp


def _rtmp_input(ctx, sg_id: str, streams=("live/stream1", "live/stream2"), tags=None) -> dict:
    kwargs = {"Name": ctx.unique_name("sim2real-ml-in-"), "Type": "RTMP_PUSH",
              "Destinations": [{"StreamName": s} for s in streams], "InputSecurityGroups": [sg_id]}
    if tags:
        kwargs["Tags"] = tags
    inp = ctx.client("medialive").create_input(**kwargs)["Input"]
    return _track_input(ctx, inp)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
