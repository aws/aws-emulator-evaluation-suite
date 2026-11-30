"""efs-access-point-invalid-root-directory-rejected."""

from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "efs-access-point-invalid-root-directory-rejected"
GROUP = "access-point"
SERVICES = ["efs"]


@tags("axis:rejection", "concern:negative-classes", "plane:control", "cap:c1")
def run(ctx) -> None:
    """A relative root path, a non-octal `Permissions` value and a missing file system each refuse
    `CreateAccessPoint` with their own exact code, and none leaves an access point behind. A valid
    request on the same file system still succeeds (positive control).
    """
    efs = ctx.client("efs")
    fid = _file_system(ctx)
    good_root = {"Path": "/dynamic_provisioning/ok",
                 "CreationInfo": {"OwnerUid": 1000, "OwnerGid": 1000, "Permissions": "700"}}

    cases = (
        ("relative path", fid, {"Path": "dynamic_provisioning/bad"}, "ValidationException"),
        ("permissions 999", fid, {**good_root, "CreationInfo": {**good_root["CreationInfo"],
                                                              "Permissions": "999"}},
         "ValidationException"),
        ("missing file system", "fs-0123456789abcdef0", good_root, "FileSystemNotFound"),
    )
    for what, target, root, want in cases:
        code = _error_code(lambda t=target, r=root: efs.create_access_point(
            FileSystemId=t, ClientToken=ctx.unique_name("sim2real-ap-"), RootDirectory=r))
        assert code == want, f"{what}: CreateAccessPoint gave {code!r}, expected {want!r}"

    left = _access_points(efs, fid)
    assert left == [], f"refused requests left access points on {fid}: {left!r}"

    ok = efs.create_access_point(FileSystemId=fid, ClientToken=ctx.unique_name("sim2real-ap-"),
                                 RootDirectory=good_root)
    # The by-file-system listing lags a create by a moment: poll until the control appears, then
    # require it to be the ONLY point — the differential barrier for the refusals' absence.
    ids = _poll(lambda: [a["AccessPointId"] for a in _access_points(efs, fid)],
                lambda got: ok["AccessPointId"] in got, 60.0, f"{ok['AccessPointId']} listed")
    assert ids == [ok["AccessPointId"]], f"after the control the file system holds {ids!r}"


def _error_code(fn) -> str:
    """The AWS error code fn() raises; raises itself when the call SUCCEEDS."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


_FS_DEADLINE_S = 180.0


def _file_system(ctx) -> str:
    """An encrypted file system under a sim2real name, deleted (with its access points) at cleanup."""
    efs = ctx.client("efs")
    name = ctx.unique_name("sim2real-scn-efsfips-")
    fs = efs.create_file_system(CreationToken=name, Encrypted=True,
                                Tags=[{"Key": "Name", "Value": name},
                                      {"Key": "sim2real", "Value": "compute-and-data"}])
    fid = fs["FileSystemId"]
    ctx.on_cleanup(lambda: _drop_file_system(ctx, fid))
    _poll(lambda: efs.describe_file_systems(FileSystemId=fid)["FileSystems"][0]["LifeCycleState"],
          lambda s: s == "available", _FS_DEADLINE_S, f"file system {fid} available")
    return fid


def _access_points(efs, fid: str) -> list:
    out: list = []
    kwargs = {"FileSystemId": fid}
    while True:
        resp = efs.describe_access_points(**kwargs)
        out.extend(resp.get("AccessPoints") or [])
        if not resp.get("NextToken"):
            return out
        kwargs["NextToken"] = resp["NextToken"]


def _drop_file_system(ctx, fid: str) -> None:
    from botocore.exceptions import ClientError

    efs = ctx.client("efs")
    for ap in _access_points(efs, fid):
        try:
            efs.delete_access_point(AccessPointId=ap["AccessPointId"])
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessPointNotFound":
                raise
    try:
        efs.delete_file_system(FileSystemId=fid)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "FileSystemNotFound":
            raise


def _poll(probe, done, deadline_s: float, what: str):
    deadline = time.monotonic() + deadline_s
    while True:
        last = probe()
        if done(last):
            return last
        assert time.monotonic() < deadline, f"{what} not reached within {deadline_s}s: {last!r}"
        time.sleep(2.0)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
