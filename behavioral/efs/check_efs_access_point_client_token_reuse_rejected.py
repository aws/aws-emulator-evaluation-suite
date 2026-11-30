"""efs-access-point-client-token-reuse-rejected."""

from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "efs-access-point-client-token-reuse-rejected"
GROUP = "access-point"
SERVICES = ["efs"]

_DRIVER_TAG = "efs.csi.aws.com/cluster"


@tags("axis:rejection", "concern:negative-classes", "plane:control", "cap:c1")
def run(ctx) -> None:
    """A same-ClientToken CreateAccessPoint retry is refused `AccessPointAlreadyExists`, naming the
    existing point's id in the error body, both while it is `creating` and once `available` — never
    the original response replayed back, and never a second point minted.
    """
    from botocore.exceptions import ClientError

    efs = ctx.client("efs")
    fid = _file_system(ctx)
    token = ctx.unique_name("sim2real-ap-")
    req = {"FileSystemId": fid, "ClientToken": token,
           "RootDirectory": {"Path": f"/dynamic_provisioning/pvc-{token[-8:]}"},
           "Tags": [{"Key": _DRIVER_TAG, "Value": "true"}]}

    first = efs.create_access_point(**req)  # positive control
    apid = first["AccessPointId"]

    def retry() -> dict:
        try:
            efs.create_access_point(**req)
        except ClientError as exc:
            return exc.response
        raise AssertionError("a same-token CreateAccessPoint succeeded; real AWS refuses it")

    early = retry()
    assert early["Error"]["Code"] == "AccessPointAlreadyExists", (
        f"a same-token retry while {apid} is creating gave {early['Error']!r}"
    )
    expected_msg = None  # AWS sends this error with no Message member
    assert early["Error"].get("Message") == expected_msg, (
        f"expected message {expected_msg!r}, got {early['Error'].get('Message')!r}"
    )
    assert early.get("AccessPointId") == apid, (
        f"the refusal names {early.get('AccessPointId')!r}, the existing point is {apid!r}"
    )

    _poll(lambda: efs.describe_access_points(AccessPointId=apid)["AccessPoints"][0]
          ["LifeCycleState"], lambda s: s == "available", 120.0, f"{apid} available")
    late = retry()
    assert late["Error"]["Code"] == "AccessPointAlreadyExists", (
        f"a same-token retry after {apid} is available gave {late['Error']!r}"
    )
    assert late["Error"].get("Message") == expected_msg, (
        f"expected message {expected_msg!r}, got {late['Error'].get('Message')!r}"
    )
    assert late.get("AccessPointId") == apid, f"the late refusal names {late.get('AccessPointId')!r}"

    ids = _poll(lambda: [a["AccessPointId"] for a in _access_points(efs, fid)],
                lambda got: apid in got, 60.0, f"{apid} listed")
    assert ids == [apid], f"after two refused retries the file system holds {ids!r}"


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
    try:
        for ap in _access_points(efs, fid):
            efs.delete_access_point(AccessPointId=ap["AccessPointId"])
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
