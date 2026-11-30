"""neptune-loader-role-trust-policy-round-trips-rds-principal."""

from __future__ import annotations

import json


from botocore.exceptions import ClientError

from behavioral_harness import tags


CHECK = "neptune-loader-role-trust-policy-round-trips-rds-principal"
GROUP = "config-round-trip"
SERVICES = ['ec2', 'lambda', 's3']


_XSVC_PREFIX = "sim2real-xsvc-"


def _tags_kv():
    return [{"Key": "sim2real", "Value": "streaming-and-iot"},
            {"Key": "sim2real:managed", "Value": "true"}]


def _xname(ctx, kind):
    """A unique resource name: sim2real-xsvc-<kind>-<uuid>."""
    return ctx.unique_name(f"{_XSVC_PREFIX}{kind}-")


def _teardown(undo, *not_found: str):
    """A cleanup step where a failed delete raises; only the resource's own not-found codes pass."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if any(code.endswith(a) or code == a for a in not_found):
                return
            raise

    return run_undo


def _create_role(ctx, service, *, managed=(), inline=None, kind="role"):
    """Create an IAM role trusted by *service*, register its teardown, return {name, arn}."""
    iam = ctx.client("iam")
    name = _xname(ctx, kind)
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Principal": {"Service": service},
                           "Action": "sts:AssumeRole"}],
        }),
        Tags=_tags_kv(),
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda: _delete_role(ctx, name))
    for pol in managed:
        iam.attach_role_policy(RoleName=name, PolicyArn=pol)
    if inline is not None:
        iam.put_role_policy(RoleName=name, PolicyName="inline",
                            PolicyDocument=json.dumps(inline))
    return {"name": name, "arn": arn}


def _delete_role(ctx, name):
    """Detach the managed policies and drop the inline ones first — IAM refuses otherwise."""
    iam = ctx.client("iam")
    try:
        attached = iam.list_attached_role_policies(RoleName=name)["AttachedPolicies"]
        inline = iam.list_role_policies(RoleName=name)["PolicyNames"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchEntity":
            return
        raise
    for pol in attached:
        _teardown(lambda p=pol: iam.detach_role_policy(RoleName=name, PolicyArn=p["PolicyArn"]),
                  "NoSuchEntity")()
    for pol_name in inline:
        _teardown(lambda n=pol_name: iam.delete_role_policy(RoleName=name, PolicyName=n),
                  "NoSuchEntity")()
    _teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity")()


@tags("axis:happy-path", "concern:representation", "plane:control")
def run(ctx) -> None:
    """GetRole decodes the stored trust document instead of echoing CreateRole's encoded
    string, and the defaults IAM applies to an unconfigured role (MaxSessionDuration 3600,
    Path "/") are present on the read rather than absent."""
    iam = ctx.client("iam")
    bucket_arn = f"arn:aws:s3:::{_xname(ctx, 'loader')}"
    # Neptune runs on RDS infrastructure, so the loader role's trust principal is rds.amazonaws.com.
    role = _create_role(ctx, "rds.amazonaws.com", kind="npt-loader", inline={
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": ["s3:GetObject", "s3:ListBucket"],
                       "Resource": [bucket_arn, bucket_arn + "/*"]}]})

    got = iam.get_role(RoleName=role["name"])["Role"]
    doc = got["AssumeRolePolicyDocument"]
    assert isinstance(doc, dict), (
        f"GetRole must return the trust document DECODED, as a mapping; botocore handed back "
        f"{type(doc).__name__} ({doc!r}). A target that returns the raw URL-encoded string breaks "
        f"every caller that indexes into it"
    )
    assert doc["Statement"][0]["Principal"] == {"Service": "rds.amazonaws.com"}, (
        f"the loader role's trust principal reads {doc['Statement'][0]['Principal']!r}; Neptune is "
        f"built on RDS infrastructure, so it assumes the role as rds.amazonaws.com"
    )
    assert doc["Version"] == "2012-10-17", (
        f"the trust document version reads {doc['Version']!r}, expected the value that was sent"
    )
    assert got["MaxSessionDuration"] == 3600, (
        f"MaxSessionDuration reads {got.get('MaxSessionDuration')!r}; nothing set it, so IAM's "
        f"3600-second default must be present and applied, not absent"
    )
    assert got["Path"] == "/", f"Path reads {got.get('Path')!r}, expected the '/' default"
    assert got["Arn"] == role["arn"], (
        f"GetRole reports Arn {got['Arn']!r} but CreateRole returned {role['arn']!r}"
    )
    assert "RoleLastUsed" in got, (
        f"a never-used role still reports RoleLastUsed as an (empty) structure; GetRole returned "
        f"keys {sorted(got)!r}"
    )

    inline = iam.get_role_policy(RoleName=role["name"], PolicyName="inline")["PolicyDocument"]
    assert isinstance(inline, dict), (
        f"GetRolePolicy must also decode the document; got {type(inline).__name__} ({inline!r})"
    )
    assert inline["Statement"][0]["Resource"] == [bucket_arn, bucket_arn + "/*"], (
        f"the inline policy's Resource list reads {inline['Statement'][0]['Resource']!r}, expected "
        f"the bucket and its objects in the order they were sent — a reordered list is a different "
        f"document"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
