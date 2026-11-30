"""efs-access-point-shaped-like-csi-dynamic-provisioning-round-trips."""

from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "efs-access-point-shaped-like-csi-dynamic-provisioning-round-trips"
GROUP = "access-point"
SERVICES = ["efs"]

#: The tag the EFS CSI driver stamps on every access point it provisions; its recommended IAM
#: policy only lets it create and delete access points carrying it.
_DRIVER_TAG = "efs.csi.aws.com/cluster"


@tags("axis:happy-path", "concern:representation", "plane:control", "cap:c1")
def run(ctx) -> None:
    """An access point shaped like the EFS CSI driver's dynamic provisioning round-trips in full:
    the POSIX identity (with its secondary gid list), the root directory's CreationInfo, and the
    driver tag, identically from three independent reads, as the point settles into `available`.
    """
    efs = ctx.client("efs")
    fid = _file_system(ctx)
    token = ctx.unique_name("sim2real-ap-")
    name = ctx.unique_name("sim2real-scn-efsfips-ap-")
    posix = {"Uid": 1000, "Gid": 1000, "SecondaryGids": [2000]}
    root = {"Path": f"/dynamic_provisioning/pvc-{token[-8:]}",
            "CreationInfo": {"OwnerUid": 1000, "OwnerGid": 1000, "Permissions": "700"}}
    tags_in = [{"Key": _DRIVER_TAG, "Value": "true"}, {"Key": "Name", "Value": name}]

    ap = efs.create_access_point(FileSystemId=fid, ClientToken=token, PosixUser=posix,
                                 RootDirectory=root, Tags=tags_in)
    apid = ap["AccessPointId"]
    assert ap["FileSystemId"] == fid, f"the access point belongs to {ap['FileSystemId']!r}"
    assert ap.get("Name") == name, f"the access point Name is {ap.get('Name')!r}, tagged {name!r}"

    state = _poll(lambda: efs.describe_access_points(AccessPointId=apid)["AccessPoints"][0]
                  ["LifeCycleState"], lambda s: s != "creating", 120.0, f"{apid} leaves creating")
    assert state == "available", f"{apid} settled {state!r}"

    by_id = efs.describe_access_points(AccessPointId=apid)["AccessPoints"]
    assert len(by_id) == 1, f"describe by id returned {len(by_id)} access points"
    by_fs = _poll(lambda: [a for a in _access_points(efs, fid) if a["AccessPointId"] == apid],
                  lambda got: bool(got), 60.0, f"{apid} listed by file system")
    assert len(by_fs) == 1, f"describe by file system lists {apid} {len(by_fs)} times"
    for view, got in (("by id", by_id[0]), ("by file system", by_fs[0])):
        assert got["PosixUser"] == posix, f"{view}: PosixUser {got['PosixUser']!r}, sent {posix!r}"
        assert got["RootDirectory"] == root, (
            f"{view}: RootDirectory {got['RootDirectory']!r}, sent {root!r}"
        )
    tags_out = efs.list_tags_for_resource(ResourceId=apid)["Tags"]
    assert sorted((t["Key"], t["Value"]) for t in tags_out) == sorted(
        (t["Key"], t["Value"]) for t in tags_in), f"ListTagsForResource returned {tags_out!r}"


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
