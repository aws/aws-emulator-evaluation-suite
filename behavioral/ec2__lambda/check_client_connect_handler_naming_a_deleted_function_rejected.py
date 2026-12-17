"""client-connect-handler-naming-a-deleted-function-rejected."""
from __future__ import annotations

import datetime
import io
import json
import time
import zipfile

from botocore.exceptions import ClientError
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from behavioral_harness import tags

CHECK = "client-connect-handler-naming-a-deleted-function-rejected"
GROUP = "connection-authorization"
SERVICES = ["ec2", "lambda"]

_EXEC_POLICY = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
_LAMBDA_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
})
_AUTHORIZER = (
    "def handler(event, context):\n"
    "    return {'allow': True, 'error-msg-on-denied-connection': '',\n"
    "            'posture-compliance-statuses': [], 'schema-version': 'v3'}\n"
)
_ENDPOINT_GONE = "InvalidClientVpnEndpointId.NotFound"


def _teardown(undo, *not_found):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but succeeded: {result!r}")


def _server_certificate():
    """A throwaway CA and a server certificate it signs, as PEM (cert, key, chain)."""
    now = datetime.datetime.now(datetime.timezone.utc)
    ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "root.cvpn.example")])
    ca_cert = (
        x509.CertificateBuilder().subject_name(issuer).issuer_name(issuer)
        .public_key(ca_key.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=10))
        .not_valid_after(now + datetime.timedelta(days=3))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .sign(ca_key, hashes.SHA256())
    )
    leaf_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    usage = x509.KeyUsage(digital_signature=True, key_encipherment=True, content_commitment=False,
                          data_encipherment=False, key_agreement=False, key_cert_sign=False,
                          crl_sign=False, encipher_only=False, decipher_only=False)
    leaf = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "gw.cvpn.example")]))
        .issuer_name(issuer).public_key(leaf_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=10))
        .not_valid_after(now + datetime.timedelta(days=3))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName("gw.cvpn.example")]),
                       critical=False)
        .add_extension(usage, critical=True)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .sign(ca_key, hashes.SHA256())
    )
    pem = serialization.Encoding.PEM
    key_pem = leaf_key.private_bytes(pem, serialization.PrivateFormat.TraditionalOpenSSL,
                                     serialization.NoEncryption())
    return leaf.public_bytes(pem), key_pem, ca_cert.public_bytes(pem)


def _package():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("authorizer.py", _AUTHORIZER)
    return buf.getvalue()


def _remove_role(iam, name):
    _teardown(lambda: iam.detach_role_policy(RoleName=name, PolicyArn=_EXEC_POLICY),
              "NoSuchEntity")()
    _teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity")()


def _create_authorizer(lam, name, role_arn):
    """Create the handler function, retrying while the new execution role is not yet assumable."""
    for attempt in range(10):
        try:
            arn = lam.create_function(
                FunctionName=name, Runtime="python3.13", Handler="authorizer.handler",
                Role=role_arn, Code={"ZipFile": _package()}, Timeout=10,
                Tags={"sim2real": CHECK},
            )["FunctionArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return arn


def _delete_function_until_gone(lam, name):
    lam.delete_function(FunctionName=name)
    deadline = time.monotonic() + 60
    while time.monotonic() < deadline:
        try:
            lam.get_function(FunctionName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"function {name!r} still readable 60s after DeleteFunction")


def _remove_endpoint(ec2, endpoint_id):
    """Delete the endpoint and wait until it no longer describes, so its certificate is free."""
    try:
        ec2.delete_client_vpn_endpoint(ClientVpnEndpointId=endpoint_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == _ENDPOINT_GONE:
            return
        raise
    deadline = time.monotonic() + 150
    while time.monotonic() < deadline:
        try:
            found = ec2.describe_client_vpn_endpoints(
                ClientVpnEndpointIds=[endpoint_id])["ClientVpnEndpoints"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == _ENDPOINT_GONE:
                return
            raise
        if not found or found[0]["Status"]["Code"] == "deleted":
            return
        time.sleep(2)
    raise AssertionError("Client VPN endpoint still present 150s after its delete")


def _connect_options(ec2, endpoint_id):
    endpoint = ec2.describe_client_vpn_endpoints(
        ClientVpnEndpointIds=[endpoint_id])["ClientVpnEndpoints"][0]
    return endpoint.get("ClientConnectOptions") or {}


def _options_until(ec2, endpoint_id, want):
    """Poll the endpoint's connect options until ``want(options)`` holds."""
    deadline = time.monotonic() + 60
    opts = _connect_options(ec2, endpoint_id)
    while not want(opts):
        if time.monotonic() > deadline:
            raise AssertionError(f"connect options never converged; last {opts!r}")
        time.sleep(2)
        opts = _connect_options(ec2, endpoint_id)
    return opts


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:control",
      "depends:aws-managed-policy:AWSLambdaBasicExecutionRole")
def run(ctx) -> None:
    """A Client VPN endpoint resolves its client connect handler in Lambda: once the function is
    deleted the same ARN is refused as not found, and it is accepted again once recreated.

    Reference: https://docs.aws.amazon.com/vpn/latest/clientvpn-admin/connection-authorization.html
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    ec2 = ctx.client("ec2")
    acm = ctx.client("acm")

    role = ctx.unique_name("sim2real-xsvc-cvpn-exec-")
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=_LAMBDA_TRUST,
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(lambda: _remove_role(iam, role))
    iam.attach_role_policy(RoleName=role, PolicyArn=_EXEC_POLICY)

    # The handler's name must carry the AWSClientVPN- prefix.
    fn = ctx.unique_name("AWSClientVPN-sim2real-")
    fn_arn = _create_authorizer(lam, fn, role_arn)
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))

    cert, key, chain = _server_certificate()
    cert_arn = acm.import_certificate(
        Certificate=cert, PrivateKey=key, CertificateChain=chain,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["CertificateArn"]
    ctx.on_cleanup(_teardown(lambda: acm.delete_certificate(CertificateArn=cert_arn),
                             "ResourceNotFoundException"))

    endpoint_id = ec2.create_client_vpn_endpoint(
        ClientCidrBlock="10.177.0.0/22", ServerCertificateArn=cert_arn,
        AuthenticationOptions=[{"Type": "certificate-authentication",
                                "MutualAuthentication": {"ClientRootCertificateChainArn": cert_arn}}],
        ConnectionLogOptions={"Enabled": False},
        ClientConnectOptions={"Enabled": False},
        Description="sim2real client connect handler",
        TagSpecifications=[{"ResourceType": "client-vpn-endpoint",
                            "Tags": [{"Key": "sim2real", "Value": CHECK}]}],
    )["ClientVpnEndpointId"]
    ctx.on_cleanup(lambda: _remove_endpoint(ec2, endpoint_id))
    _options_until(ec2, endpoint_id, lambda o: o.get("Enabled") is False)

    enable = {"Enabled": True, "LambdaFunctionArn": fn_arn}
    ec2.modify_client_vpn_endpoint(ClientVpnEndpointId=endpoint_id, ClientConnectOptions=enable)
    opts = _options_until(ec2, endpoint_id, lambda o: o.get("Enabled") is True)
    assert opts.get("LambdaFunctionArn") == fn_arn, (
        f"the live function was not taken as the handler: {opts!r}")

    ec2.modify_client_vpn_endpoint(ClientVpnEndpointId=endpoint_id,
                                   ClientConnectOptions={"Enabled": False})
    _options_until(ec2, endpoint_id, lambda o: o.get("Enabled") is False)

    _delete_function_until_gone(lam, fn)
    code, message = _refusal(lambda: ec2.modify_client_vpn_endpoint(
        ClientVpnEndpointId=endpoint_id, ClientConnectOptions=enable))
    # The message names the handler's ARN; grade it as a placeholder in the fixed template.
    got = (code, message.replace(fn_arn, "<function-arn>"))
    expected = ("InvalidParameterValue", "Lambda function <function-arn> not found")
    assert got == expected, f"enabling a deleted handler: got {got!r}, expected {expected!r}"
    after = _connect_options(ec2, endpoint_id)
    assert after.get("Enabled") is False and "LambdaFunctionArn" not in after, (
        f"the refused handler was recorded on the endpoint anyway: {after!r}")

    recreated = _create_authorizer(lam, fn, role_arn)
    assert recreated == fn_arn, "the recreated function was given a different ARN"
    ec2.modify_client_vpn_endpoint(ClientVpnEndpointId=endpoint_id, ClientConnectOptions=enable)
    restored = _options_until(ec2, endpoint_id, lambda o: o.get("Enabled") is True)
    assert restored.get("LambdaFunctionArn") == fn_arn, (
        f"the recreated function was not accepted as the handler: {restored!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
