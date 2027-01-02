"""AWS settings checks. Responses are faked with botocore's Stubber, which rejects any response or parameter
that does not match the real AWS API model."""
import json
from datetime import datetime, timezone

import pytest

import cloud_check
import worker

boto3 = pytest.importorskip("boto3")
from botocore.stub import ANY, Stubber  # noqa: E402


def client(service):
    c = boto3.client(service, region_name="us-east-1", aws_access_key_id="x", aws_secret_access_key="y")
    return c, Stubber(c)


def run(check, c, stub):
    with stub:
        items = list(check(c, "us-east-1"))
    stub.assert_no_pending_responses()
    return items


def test_load_balancer_listeners():
    c, s = client("elbv2")
    arn = "arn:aws:elasticloadbalancing:us-east-1:1:loadbalancer/app/web/1"
    s.add_response("describe_load_balancers", {"LoadBalancers": [{"LoadBalancerArn": arn, "LoadBalancerName": "web", "Scheme": "internet-facing"}]})
    s.add_response("describe_listeners", {"Listeners": [
        {"Port": 443, "Protocol": "HTTPS", "SslPolicy": "ELBSecurityPolicy-2016-08"},
        {"Port": 80, "Protocol": "HTTP", "DefaultActions": [{"Type": "forward"}]},
        {"Port": 8080, "Protocol": "HTTP", "DefaultActions": [{"Type": "redirect", "RedirectConfig": {"Protocol": "HTTPS", "StatusCode": "HTTP_301"}}]},
    ]}, {"LoadBalancerArn": arn})
    s.add_response("describe_ssl_policies", {"SslPolicies": [{"Name": "ELBSecurityPolicy-2016-08", "SslProtocols": ["TLSv1", "TLSv1.1", "TLSv1.2"]}]},
                   {"Names": ["ELBSecurityPolicy-2016-08"]})
    tls, plain, redirect = run(cloud_check.check_load_balancers, c, s)
    assert tls["status"] == "risk" and "TLSv1, TLSv1.1" in tls["summary"] and tls["quantum"] == "vulnerable"
    assert plain["status"] == "risk" and redirect["status"] == "ok"


def test_certificates():
    c, s = client("acm")
    s.add_response("list_certificates", {"CertificateSummaryList": [
        {"DomainName": "old.example", "KeyAlgorithm": "RSA_2048", "NotAfter": datetime(2020, 1, 1, tzinfo=timezone.utc)},
        {"DomainName": "ok.example", "KeyAlgorithm": "EC_prime256v1", "InUse": True, "NotAfter": datetime(2099, 1, 1, tzinfo=timezone.utc)},
    ]}, {"Includes": ANY})
    old, ok = run(cloud_check.check_certificates, c, s)
    assert old["status"] == "risk" and "expired" in old["summary"]
    assert ok["status"] == "ok" and ok["quantum"] == "vulnerable"


def test_keys():
    c, s = client("kms")
    s.add_response("list_keys", {"Keys": [{"KeyId": "k1"}, {"KeyId": "k2"}, {"KeyId": "k3"}]})
    meta = lambda i, spec, manager="CUSTOMER": {"KeyMetadata": {"KeyId": i, "KeySpec": spec, "KeyManager": manager, "KeyState": "Enabled"}}
    s.add_response("describe_key", meta("k1", "SYMMETRIC_DEFAULT"), {"KeyId": "k1"})
    s.add_response("get_key_rotation_status", {"KeyRotationEnabled": False}, {"KeyId": "k1"})
    s.add_response("describe_key", meta("k2", "RSA_2048"), {"KeyId": "k2"})
    s.add_response("describe_key", meta("k3", "SYMMETRIC_DEFAULT", "AWS"), {"KeyId": "k3"})
    rotation, rsa = run(cloud_check.check_keys, c, s)
    assert rotation["status"] == "risk" and rotation["severity"] == "Low"
    assert rsa["quantum"] == "vulnerable" and rsa["status"] == "ok"


def test_databases_and_disks():
    c, s = client("rds")
    s.add_response("describe_db_instances", {"DBInstances": [{"DBInstanceIdentifier": "a", "Engine": "mysql", "StorageEncrypted": False}]})
    assert run(cloud_check.check_databases, c, s)[0]["status"] == "risk"
    c, s = client("ec2")
    s.add_response("describe_volumes", {"Volumes": [{"VolumeId": "vol-1", "Encrypted": True, "Attachments": [{"InstanceId": "i-1"}]}]})
    assert run(cloud_check.check_volumes, c, s)[0]["status"] == "ok"


class FakeSession:
    """sts answers; every other service refuses the login."""
    def __init__(self, sts_error=None):
        self.sts_error = sts_error

    def client(self, service, **_):
        outer = self

        class Client:
            def get_caller_identity(self):
                if outer.sts_error:
                    raise outer.sts_error
                return {"Account": "123456789012"}

            def __getattr__(self, name):
                error = Exception("denied")
                error.response = {"Error": {"Code": "AccessDenied"}}
                raise error

        return Client()


def test_refused_services_are_listed_as_not_checked():
    report = cloud_check.scan_aws({"regions": ["us-east-1"]}, session=FakeSession())
    assert report["counts"] == {"risk": 0, "unknown": 6, "ok": 0}
    assert all("not allowed" in i["summary"] for i in report["items"])


def test_bad_login_fails_the_scan_without_showing_the_key():
    error = Exception("secret-value")
    error.response = {"Error": {"Code": "InvalidClientTokenId"}}
    with pytest.raises(cloud_check.CloudScanError) as raised:
        cloud_check.scan_aws({"secret_access_key": "secret-value"}, ["us-east-1"], session=FakeSession(error))
    assert "InvalidClientTokenId" in str(raised.value) and "secret-value" not in str(raised.value)


def test_cloud_logins_are_separate_from_ssh_and_database_logins(tmp_path, monkeypatch):
    creds = tmp_path / "credentials.json"
    creds.write_text(json.dumps({"aws-ro": {"type": "aws", "access_key_id": "AKIAX"}, "ssh-ro": {"username": "u"}}), encoding="utf-8")
    monkeypatch.setattr(worker, "CREDENTIALS_FILE", creds)
    assert worker.cloud_account_names() == ["aws-ro"]
    assert worker.ssh_credential_names() == ["ssh-ro"]
    assert worker.db_credential_names() == []
