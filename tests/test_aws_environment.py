from copy import deepcopy
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace as NS
import unittest

from defense.aws_environment import ACK, PAB, aws_scope, observe
from defense.change_monitor import ChangeFeed
from defense.collection_runtime import read_cycle
from defense.discovery import reconcile
from defense.engine import ContractError
from test_deployment_changes import Kube, page, T1, T2, T3, KEY

D = Path(__file__).resolve().parents[1] / "defense/aws_examples"
CFG = read_cycle(D / "config.json")
PROFILE = read_cycle(D / "profile.json")
OWNER = CFG["account_id"]
REGION = CFG["region"]
VPC = {"VpcId": "vpc-aaaaaaaa", "OwnerId": OWNER, "State": "available", "InstanceTenancy": "default",
       "IsDefault": False, "Tags": [{"Key": "sensitive-label"}]}
BUCKET = {"Name": "example-orders", "BucketRegion": REGION}


def cr(kind):
    group, version, _, name = ACK[kind]
    meta = {"ownerAccountID": OWNER, "region": REGION, "partition": "aws"}
    status = {"ackResourceMetadata": meta,
              "conditions": [{"type": "ACK.ResourceSynced", "status": "True", "message": "sensitive-debug"}]}
    if kind == "bucket":
        meta["arn"] = "arn:aws:s3:::example-orders"
        spec = {"name": "example-orders", "publicAccessBlock": {field: True for field in PAB}}
    else:
        status.update(vpcID=VPC["VpcId"], state="available")
        spec = {"instanceTenancy": "dedicated", "tags": [{"value": "sensitive-tag"}]}
    return {"apiVersion": group + "/" + version, "kind": name,
            "metadata": {"namespace": "ack", "uid": kind+"-uid", "name": "example-"+kind},
            "spec": spec, "status": status}


class AWS:
    def __init__(self):
        self.meta = NS(region_name=REGION)
        self.owner = OWNER
        self.vpcs = [{"Vpcs": [VPC]}]
        self.buckets = [{"Buckets": [BUCKET]}]
        self.flags = {field: True for field in PAB.values()}
        self.calls = []
        self.clients = dict(sts=self, ec2=self, s3=self)

    def get_caller_identity(self):
        return {"Account": self.owner}

    def describe_vpcs(self, **kwargs):
        self.calls.append(kwargs)
        return self.vpcs.pop(0)

    def list_buckets(self, **kwargs):
        self.calls.append(kwargs)
        return self.buckets.pop(0)

    def get_public_access_block(self, **kwargs):
        self.calls.append(kwargs)
        if isinstance(self.flags, Exception):
            raise self.flags
        return {"PublicAccessBlockConfiguration": self.flags}


class EnvironmentTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.db = Path(tmp.name) / "env.db"

    def poll(self, aws=None, kube=None, kinds=("vpc", "bucket"), at=T1, profile=None):
        return observe(CFG, self.db, KEY, (kube, kube) if kube else None,
                       aws.clients if aws else None, kinds, lambda: at, profile)

    def read(self, stream):
        with ChangeFeed(self.db, aws_scope(CFG)) as feed:
            return [r["evidence"] for r in feed.read()["records"] if r["evidence"]["source"] == stream]

    def test_two_authorities_and_graph_identity(self):
        aws = AWS()
        aws.flags["BlockPublicAcls"] = False
        kube = Kube([page(cr("vpc")), page(cr("bucket"))])
        result = self.poll(aws, kube, profile=PROFILE)
        self.assertTrue(all(s["status"] == "collected" for s in result["streams"].values()))
        graph = reconcile(result["bundle"], PROFILE, T1)
        self.assertEqual(len(graph["assets"]), 2)
        ids = {a["asset_id"] for a in graph["assets"]}
        for stream, field in (("comparison_vpc", "tenancy"), ("comparison_bucket", "BlockPublicAcls")):
            current = self.read(stream)[0]["current"]
            self.assertEqual(current["differing_fields"], [field])
            self.assertIn(current["asset_id"], ids)
            self.assertFalse(current["control_effectiveness_verified"])
        self.assertEqual(aws.calls[-1]["ExpectedBucketOwner"], OWNER)
        self.assertEqual(aws.calls[1]["BucketRegion"], REGION)
        self.assertEqual(kube.calls[0]["group"], "ec2.services.k8s.aws")
        self.assertEqual(kube.calls[1]["plural"], "buckets")
        self.assertNotIn(b"sensitive-", self.db.read_bytes())
        self.assertTrue(all(a["attributes"]["network_exposure"]["status"] == "unknown" for a in graph["assets"]))

    def test_aws_only_pagination(self):
        aws = AWS()
        aws.vpcs = [{"Vpcs": [], "NextToken": "cursor-vpc"}, {"Vpcs": [VPC]}]
        aws.buckets = [{"Buckets": [], "ContinuationToken": "cursor-bucket"}, {"Buckets": [BUCKET]}]
        r = self.poll(aws)
        self.assertEqual(set(r["streams"]), {"aws_vpc", "aws_bucket"})
        self.assertEqual(aws.calls[1]["NextToken"], "cursor-vpc")
        self.assertEqual(aws.calls[3]["ContinuationToken"], "cursor-bucket")
        self.assertNotIn(b"cursor-", self.db.read_bytes())

    def test_ack_only_and_pending_controller(self):
        item = cr("vpc")
        item["status"] = {}
        r = self.poll(kube=Kube([page(item)]), kinds=("vpc",))
        self.assertEqual(r["streams"]["ack_vpc"]["changes"], 1)
        self.assertIsNone(self.read("ack_vpc")[0]["current"]["asset"])
        item["status"] = cr("vpc")["status"]
        item["status"]["conditions"].append({"type": "ACK.Terminal", "status": "True"})
        self.poll(AWS(), Kube([page(item)]), ("vpc",), T2)
        self.assertIn("controller_error_reported", self.read("comparison_vpc")[0]["current"]["unknown_or_review"])

    def test_no_silent_reset_on_account_pagination_or_region_failure(self):
        self.poll(AWS())
        for mutate in (lambda a: setattr(a, "owner", "111111111111"),
                       lambda a: setattr(a.meta, "region_name", "us-east-1"),
                       lambda a: setattr(a, "vpcs", [{"Vpcs": [dict(VPC, OwnerId="111111111111")]}]),
                       lambda a: setattr(a, "vpcs", [{"Vpcs": [], "NextToken": "a"}]*2)):
            aws = AWS()
            mutate(aws)
            r = self.poll(aws, kinds=("vpc",), at=T2, profile=PROFILE)
            self.assertEqual(r["streams"]["aws_vpc"]["status"], "unavailable")
            self.assertEqual(r["bundle"]["batches"][0]["coverage"], "unknown")
        self.assertEqual(len(self.read("aws_vpc")), 1)
        r = self.poll(AWS(), at=T3)
        self.assertEqual(r["streams"]["aws_vpc"]["changes"], 0)

    def test_unavailable_control_is_unknown_and_can_recover(self):
        aws = AWS()
        aws.flags = PermissionError("sensitive-error")
        k = Kube([page(cr("bucket"))])
        r = self.poll(aws, k, ("bucket",))
        self.assertEqual(r["streams"]["aws_bucket"]["status"], "partial")
        result = self.read("comparison_bucket")[0]["current"]
        self.assertEqual(result["differing_fields"], [])
        self.assertIn("unavailable", result["unknown_or_review"])
        self.poll(AWS(), Kube([page(cr("bucket"))]), ("bucket",), T2)
        self.assertEqual(self.read("comparison_bucket")[-1]["current"]["unknown_or_review"], [])
        self.assertNotIn(b"sensitive-error", self.db.read_bytes())

    def test_ack_owner_mismatch_preserves_other_source(self):
        item = cr("bucket")
        item["status"]["ackResourceMetadata"]["ownerAccountID"] = "111111111111"
        r = self.poll(AWS(), Kube([page(item)]), ("bucket",))
        self.assertEqual(r["streams"]["ack_bucket"]["status"], "unavailable")
        self.assertEqual(r["streams"]["aws_bucket"]["status"], "collected")
        self.assertEqual(self.read("comparison_bucket"), [])

    def test_wrong_arn_missing_direct_and_tenant(self):
        item = cr("bucket")
        item["status"]["ackResourceMetadata"]["arn"] = "arn:aws:s3:::another"
        r = self.poll(kube=Kube([page(item)]), kinds=("bucket",))
        self.assertEqual(r["streams"]["ack_bucket"]["status"], "unavailable")
        aws = AWS()
        aws.buckets = [{"Buckets": []}]
        self.poll(aws, Kube([page(cr("bucket"))]), ("bucket",), T2)
        self.assertIn("direct_resource_not_observed", self.read("comparison_bucket")[0]["current"]["unknown_or_review"])
        with self.assertRaises(ContractError):
            self.poll(AWS(), profile=dict(PROFILE, tenant_id="other"))


    def test_subnet_direct_and_ack(self):
        aws = AWS()
        row = {"SubnetId": "subnet-aaaaaaaa", "VpcId": VPC["VpcId"], "OwnerId": OWNER,
               "State": "available", "MapPublicIpOnLaunch": False}
        aws.describe_subnets = lambda **kwargs: {"Subnets": [row]}
        item = cr("subnet")
        item["status"]["subnetID"] = row["SubnetId"]
        item["spec"] = {"vpcID": row["VpcId"], "mapPublicIPOnLaunch": True}
        result = self.poll(aws, Kube([page(item)]), ("subnet",), profile=PROFILE)
        self.assertEqual(result["streams"]["aws_subnet"]["status"], "collected")
        self.assertEqual(self.read("comparison_subnet")[0]["current"]["differing_fields"], ["map_public_ip_on_launch"])
        self.assertEqual(len(reconcile(result["bundle"], PROFILE, T1)["assets"]), 1)
        row["OwnerId"] = "111111111111"
        result = self.poll(aws, kinds=("subnet",), at=T2, profile=PROFILE)
        self.assertEqual(result["streams"]["aws_subnet"]["status"], "unavailable")
        self.assertEqual(result["bundle"]["batches"][0]["coverage"], "unknown")

    def test_route_table_scoped_discovery(self):
        aws = AWS()
        row = {"RouteTableId": "rtb-aaaaaaaa", "VpcId": VPC["VpcId"], "OwnerId": OWNER}
        aws.describe_route_tables = lambda **kwargs: {"RouteTables": [row]}
        item = cr("route_table")
        item["status"]["routeTableID"] = row["RouteTableId"]
        item["spec"] = {"vpcID": row["VpcId"]}
        result = self.poll(aws, Kube([page(item)]), ("route_table",), profile=PROFILE)
        self.assertEqual(result["streams"]["aws_route_table"]["status"], "collected")
        self.assertEqual(self.read("comparison_route_table")[0]["current"]["differing_fields"], [])
        row["OwnerId"] = "111111111111"
        result = self.poll(aws, kinds=("route_table",), at=T2, profile=PROFILE)
        self.assertEqual(result["streams"]["aws_route_table"]["status"], "unavailable")
        self.assertEqual(result["bundle"]["batches"][0]["coverage"], "unknown")

    def test_security_group_counts_and_parent(self):
        aws = AWS()
        row = {"GroupId": "sg-aaaaaaaa", "VpcId": VPC["VpcId"], "OwnerId": OWNER,
               "IpPermissions": [{"IpProtocol": "tcp", "IpRanges": [{"CidrIp": "192.0.2.0/24", "Description": "private-detail"}]}],
               "IpPermissionsEgress": []}
        aws.describe_security_groups = lambda **kwargs: {"SecurityGroups": [row]}
        item = cr("security_group")
        item["status"]["id"] = row["GroupId"]
        item["spec"] = {"vpcID": "vpc-bbbbbbbb"}
        item["status"]["ackResourceMetadata"]["arn"] = f"arn:aws:ec2:{REGION}:{OWNER}:security-group/sg-aaaaaaaa"
        self.poll(aws, Kube([page(item)]), ("security_group",), profile=PROFILE)
        current = self.read("aws_security_group")[0]["current"]
        self.assertEqual(current["ingress_permission_count"], 1)
        self.assertEqual(current["egress_permission_count"], 0)
        self.assertNotIn("private-detail", json.dumps(current))
        self.assertEqual(self.read("comparison_security_group")[0]["current"]["differing_fields"], ["vpc_id"])

        for at, change in ((T2, {"IpPermissions": None}), (T3, {"OwnerId": "111111111111"})):
            aws.describe_security_groups = lambda **kwargs: {"SecurityGroups": [{**row, **change}]}
            result = self.poll(aws, kinds=("security_group",), at=at, profile=PROFILE)
            self.assertEqual(result["streams"]["aws_security_group"]["status"], "unavailable")
            self.assertEqual(result["bundle"]["batches"][0]["coverage"], "unknown")

    def test_security_group_fingerprint_changes_and_reordering(self):
        aws = AWS()
        rule = {"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443,
                "IpRanges": [{"CidrIp": "192.0.2.0/24"}, {"CidrIp": "198.51.100.0/24"}]}
        row = {"GroupId": "sg-aaaaaaaa", "VpcId": VPC["VpcId"], "OwnerId": OWNER,
               "IpPermissions": [rule], "IpPermissionsEgress": []}
        aws.describe_security_groups = lambda **kwargs: {"SecurityGroups": [row]}
        self.poll(aws, kinds=("security_group",))
        initial = self.read("aws_security_group")[0]["current"]
        rule["IpRanges"].reverse()
        rule["IpRanges"][0]["Description"] = "ignored"
        result = self.poll(aws, kinds=("security_group",), at=T2)
        self.assertEqual(result["streams"]["aws_security_group"]["changes"], 0)
        rule["FromPort"] = rule["ToPort"] = 8443
        result = self.poll(aws, kinds=("security_group",), at=T3)
        self.assertEqual(result["streams"]["aws_security_group"]["changes"], 1)
        current = self.read("aws_security_group")[-1]["current"]
        self.assertEqual(initial["ingress_permission_count"], current["ingress_permission_count"])
        self.assertNotEqual(initial["ingress_permission_fingerprint"], current["ingress_permission_fingerprint"])
        self.assertNotIn(b"192.0.2.0/24", self.db.read_bytes())

    def test_internet_gateway_attachment_and_scope(self):
        aws = AWS()
        row = {"InternetGatewayId": "igw-aaaaaaaa", "OwnerId": OWNER,
               "Attachments": [{"VpcId": VPC["VpcId"], "State": "available"}]}
        aws.describe_internet_gateways = lambda **kwargs: {"InternetGateways": [row]}
        item = cr("internet_gateway")
        item["status"]["internetGatewayID"] = row["InternetGatewayId"]
        item["spec"] = {"vpc": VPC["VpcId"]}
        item["status"]["ackResourceMetadata"]["arn"] = f"arn:aws:ec2:{REGION}:{OWNER}:internet-gateway/igw-aaaaaaaa"
        result = self.poll(aws, Kube([page(item)]), ("internet_gateway",), profile=PROFILE)
        self.assertEqual(result["streams"]["aws_internet_gateway"]["status"], "collected")
        self.assertEqual(self.read("comparison_internet_gateway")[0]["current"]["differing_fields"], [])
        current = self.read("aws_internet_gateway")[0]["current"]
        self.assertEqual(current["vpc_id"], VPC["VpcId"])
        self.assertEqual(current["attachment_state"], "available")
        row["Attachments"][0]["State"] = "detaching"
        self.poll(aws, Kube([page(item)]), ("internet_gateway",), at=T2, profile=PROFILE)
        self.assertIn("attachment_transition", self.read("comparison_internet_gateway")[-1]["current"]["unknown_or_review"])
        row["Attachments"] = []
        self.poll(aws, Kube([page(item)]), ("internet_gateway",), at=T3, profile=PROFILE)
        self.assertEqual(self.read("comparison_internet_gateway")[-1]["current"]["differing_fields"], ["vpc_id"])

    def test_internet_gateway_invalid_snapshot(self):
        aws = AWS()
        row = {"InternetGatewayId": "igw-aaaaaaaa", "OwnerId": OWNER,
               "Attachments": [{"VpcId": VPC["VpcId"], "State": "available"}]}
        aws.describe_internet_gateways = lambda **kwargs: {"InternetGateways": [row]}
        self.poll(aws, kinds=("internet_gateway",), profile=PROFILE)
        for change in ({"Attachments": None}, {"OwnerId": "111111111111"},
                       {"Attachments": [{"VpcId": "subnet-aaaaaaaa", "State": "available"}]}):
            aws.describe_internet_gateways = lambda **kwargs: {"InternetGateways": [{**row, **change}]}
            result = self.poll(aws, kinds=("internet_gateway",), at=T2, profile=PROFILE)
            self.assertEqual(result["streams"]["aws_internet_gateway"]["status"], "unavailable")
            self.assertEqual(result["bundle"]["batches"][0]["coverage"], "unknown")
        self.assertEqual(len(self.read("aws_internet_gateway")), 1)

    def test_direct_security_group_cli_requires_and_passes_key(self):
        from unittest.mock import patch
        from scripts import aws_environment as cli
        import os
        import sys
        from contextlib import redirect_stdout, redirect_stderr
        from io import StringIO

        aws = AWS()
        aws.describe_security_groups = lambda **kwargs: {"SecurityGroups": [
            {"GroupId": "sg-aaaaaaaa", "VpcId": VPC["VpcId"], "OwnerId": OWNER,
             "IpPermissions": [], "IpPermissionsEgress": []}]}
        argv = ["aws_environment.py", "--config", str(D / "config.json"),
                "--database", str(self.db), "--aws", "--kind", "security_group"]
        with patch.object(sys, "argv", argv), patch.object(cli, "aws_clients", return_value=aws.clients):
            with patch.dict(os.environ, {}, clear=True), redirect_stderr(StringIO()):
                self.assertEqual(cli.main(), 2)
            output = StringIO()
            with patch.dict(os.environ, {"WARDLATTICE_FINGERPRINT_KEY": KEY.decode()}), redirect_stdout(output):
                self.assertEqual(cli.main(), 0)
            self.assertEqual(json.loads(output.getvalue())["streams"]["aws_security_group"]["status"], "collected")

    def test_nat_gateway_pagination_and_drift(self):
        aws = AWS()
        row = {"NatGatewayId": "nat-aaaaaaaa", "VpcId": VPC["VpcId"],
               "SubnetId": "subnet-aaaaaaaa", "ConnectivityType": "public",
               "State": "available", "AvailabilityMode": "zonal",
               "NatGatewayAddresses": [{"PublicIp": "192.0.2.7"}], "FailureMessage": "private-detail"}
        pages = [{"NatGateways": [], "NextToken": "nat-cursor"}, {"NatGateways": [row]}]
        def describe(**kwargs):
            aws.calls.append(kwargs)
            return pages.pop(0)
        aws.describe_nat_gateways = describe
        item = cr("nat_gateway")
        item["status"]["natGatewayID"] = row["NatGatewayId"]
        item["status"]["ackResourceMetadata"]["arn"] = f"arn:aws:ec2:{REGION}:{OWNER}:natgateway/nat-aaaaaaaa"
        item["spec"] = {"vpcID": row["VpcId"], "subnetID": row["SubnetId"],
                        "connectivityType": "private", "availabilityMode": "zonal"}
        result = self.poll(aws, Kube([page(item)]), ("nat_gateway",), profile=PROFILE)
        self.assertEqual(result["streams"]["aws_nat_gateway"]["status"], "collected")
        self.assertEqual(aws.calls, [{"MaxResults": 100}, {"MaxResults": 100, "NextToken": "nat-cursor"}])
        current = self.read("comparison_nat_gateway")[0]["current"]
        self.assertEqual(current["differing_fields"], ["connectivity_type"])
        self.assertEqual(current["unknown_or_review"], [])
        self.assertNotIn(b"192.0.2.7", self.db.read_bytes())
        self.assertNotIn(b"private-detail", self.db.read_bytes())

    def test_regional_nat_gateway_and_failure(self):
        aws = AWS()
        row = {"NatGatewayId": "nat-aaaaaaaa", "VpcId": VPC["VpcId"],
               "ConnectivityType": "public", "State": "pending", "AvailabilityMode": "regional"}
        aws.describe_nat_gateways = lambda **kwargs: {"NatGateways": [row]}
        item = cr("nat_gateway")
        item["status"]["natGatewayID"] = row["NatGatewayId"]
        item["spec"] = {"vpcID": row["VpcId"], "connectivityType": "public", "availabilityMode": "regional"}
        self.poll(aws, Kube([page(item)]), ("nat_gateway",), profile=PROFILE)
        current = self.read("comparison_nat_gateway")[0]["current"]
        self.assertEqual(current["differing_fields"], [])
        self.assertEqual(current["unknown_or_review"], ["nat_gateway_state_not_available"])
        for change in ({"State": "bogus"}, {"VpcId": "subnet-aaaaaaaa"}, {"ConnectivityType": "bogus"}):
            aws.describe_nat_gateways = lambda **kwargs: {"NatGateways": [{**row, **change}]}
            result = self.poll(aws, kinds=("nat_gateway",), at=T2, profile=PROFILE)
            self.assertEqual(result["streams"]["aws_nat_gateway"]["status"], "unavailable")
            self.assertEqual(result["bundle"]["batches"][0]["coverage"], "unknown")
        aws.owner = "111111111111"
        result = self.poll(aws, kinds=("nat_gateway",), at=T3, profile=PROFILE)
        self.assertEqual(result["streams"]["aws_nat_gateway"]["status"], "unavailable")
        self.assertEqual(len(self.read("aws_nat_gateway")), 1)

    def test_load_balancer_paginated_arn_and_settings(self):
        aws = AWS()
        aws.clients["elbv2"] = aws
        arn = f"arn:aws:elasticloadbalancing:{REGION}:{OWNER}:loadbalancer/app/example/0123456789abcdef"
        row = {"LoadBalancerArn": arn, "VpcId": VPC["VpcId"], "Type": "application",
               "Scheme": "internet-facing", "IpAddressType": "ipv4",
               "State": {"Code": "active", "Reason": "private-reason"},
               "AvailabilityZones": [{"SubnetId": "subnet-aaaaaaaa"}, {"SubnetId": "subnet-bbbbbbbb"}],
               "SecurityGroups": ["sg-aaaaaaaa"], "DNSName": "private-name.example"}
        pages = [{"LoadBalancers": [], "NextMarker": "lb-marker"}, {"LoadBalancers": [row]}]
        def describe(**kwargs):
            aws.calls.append(kwargs)
            return pages.pop(0)
        aws.describe_load_balancers = describe
        item = cr("load_balancer")
        item["status"]["ackResourceMetadata"]["arn"] = arn
        item["status"]["vpcID"] = VPC["VpcId"]
        item["spec"] = {"type": "application", "scheme": "internal", "ipAddressType": "ipv4",
                        "subnets": ["subnet-bbbbbbbb", "subnet-aaaaaaaa"], "securityGroups": ["sg-aaaaaaaa"]}
        result = self.poll(aws, Kube([page(item)]), ("load_balancer",), profile=PROFILE)
        self.assertEqual(result["streams"]["aws_load_balancer"]["status"], "collected")
        self.assertEqual(aws.calls, [{"PageSize": 100}, {"PageSize": 100, "Marker": "lb-marker"}])
        comparison = self.read("comparison_load_balancer")[0]["current"]
        self.assertEqual(comparison["differing_fields"], ["scheme"])
        self.assertEqual(comparison["unknown_or_review"], [])
        graph = reconcile(result["bundle"], PROFILE, T1)
        self.assertEqual(graph["assets"][0]["asset_id"], comparison["asset_id"])
        self.assertEqual(graph["assets"][0]["attributes"]["network_exposure"]["status"], "unknown")
        self.assertNotIn(b"private-name", self.db.read_bytes())
        self.assertNotIn(b"private-reason", self.db.read_bytes())

    def test_load_balancer_wrong_scope_and_unresolved_references(self):
        aws = AWS()
        aws.clients["elbv2"] = aws
        arn = f"arn:aws:elasticloadbalancing:{REGION}:{OWNER}:loadbalancer/net/example/0123456789abcdef"
        row = {"LoadBalancerArn": arn, "Type": "network", "State": {"Code": "provisioning"}}
        aws.describe_load_balancers = lambda **kwargs: {"LoadBalancers": [row]}
        item = cr("load_balancer")
        item["status"]["ackResourceMetadata"]["arn"] = arn
        item["spec"] = {"type": "network", "subnetRefs": [{"from": {"name": "example"}}]}
        self.poll(aws, Kube([page(item)]), ("load_balancer",), profile=PROFILE)
        current = self.read("comparison_load_balancer")[0]["current"]
        self.assertIn("subnet_ids", current["unknown_or_review"])
        self.assertIn("load_balancer_state_not_active", current["unknown_or_review"])
        for change in ({"LoadBalancerArn": arn.replace(OWNER, "111111111111")},
                       {"Type": "application"}, {"State": {"Code": "bad"}}):
            aws.describe_load_balancers = lambda **kwargs: {"LoadBalancers": [{**row, **change}]}
            result = self.poll(aws, kinds=("load_balancer",), at=T2, profile=PROFILE)
            self.assertEqual(result["streams"]["aws_load_balancer"]["status"], "unavailable")
            self.assertEqual(result["bundle"]["batches"][0]["coverage"], "unknown")
        self.assertEqual(len(self.read("aws_load_balancer")), 1)

    def test_rds_instance_scope_and_control_signals(self):
        aws = AWS()
        aws.clients["rds"] = aws
        arn = f"arn:aws:rds:{REGION}:{OWNER}:db:example-db"
        row = {"DBInstanceArn": arn, "DBInstanceIdentifier": "example-db",
               "DbiResourceId": "db-ABCDEFGHIJKLMNOPQRSTUVWXY1", "Engine": "postgres",
               "PubliclyAccessible": True, "StorageEncrypted": True, "MultiAZ": False,
               "DeletionProtection": False, "DBInstanceStatus": "available",
               "DBSubnetGroup": {"VpcId": VPC["VpcId"]},
               "VpcSecurityGroups": [{"VpcSecurityGroupId": "sg-aaaaaaaa"}],
               "Endpoint": {"Address": "private-db.example"}, "MasterUsername": "private-user"}
        pages = [{"DBInstances": [], "Marker": "db-marker"}, {"DBInstances": [row]}]
        def describe(**kwargs):
            aws.calls.append(kwargs)
            return pages.pop(0)
        aws.describe_db_instances = describe
        item = cr("rds_instance")
        item["status"]["ackResourceMetadata"]["arn"] = arn
        item["status"]["dbiResourceID"] = row["DbiResourceId"]
        item["status"]["dbSubnetGroup"] = {"vpcID": VPC["VpcId"]}
        item["spec"] = {"dbInstanceIdentifier": "example-db", "engine": "postgres",
                        "publiclyAccessible": False, "storageEncrypted": True, "multiAZ": False,
                        "deletionProtection": True, "vpcSecurityGroupIDs": ["sg-aaaaaaaa"]}
        result = self.poll(aws, Kube([page(item)]), ("rds_instance",), profile=PROFILE)
        self.assertEqual(result["streams"]["aws_rds_instance"]["status"], "collected")
        self.assertEqual(aws.calls, [{"MaxRecords": 100}, {"MaxRecords": 100, "Marker": "db-marker"}])
        comparison = self.read("comparison_rds_instance")[0]["current"]
        self.assertEqual(comparison["differing_fields"], ["deletion_protection", "publicly_accessible"])
        self.assertEqual(comparison["unknown_or_review"], [])
        graph = reconcile(result["bundle"], PROFILE, T1)
        self.assertEqual(graph["assets"][0]["asset_id"], comparison["asset_id"])
        self.assertEqual(result["bundle"]["batches"][0]["observations"][0]["asset"]["kind"], "database")
        self.assertNotIn(b"private-db.example", self.db.read_bytes())
        self.assertNotIn(b"private-user", self.db.read_bytes())

    def test_rds_instance_rejects_foreign_arn_and_unknown_control(self):
        aws = AWS()
        aws.clients["rds"] = aws
        arn = f"arn:aws:rds:{REGION}:{OWNER}:db:example-db"
        row = {"DBInstanceArn": arn, "DBInstanceIdentifier": "example-db",
               "DbiResourceId": "db-ABCDEFGHIJKLMNOPQRSTUVWXY1", "DBInstanceStatus": "modifying"}
        aws.describe_db_instances = lambda **kwargs: {"DBInstances": [row]}
        item = cr("rds_instance")
        item["status"]["ackResourceMetadata"]["arn"] = arn
        item["status"]["dbiResourceID"] = row["DbiResourceId"]
        item["spec"] = {"storageEncrypted": True}
        self.poll(aws, Kube([page(item)]), ("rds_instance",), profile=PROFILE)
        comparison = self.read("comparison_rds_instance")[0]["current"]
        self.assertEqual(comparison["differing_fields"], [])
        self.assertIn("storage_encrypted", comparison["unknown_or_review"])
        self.assertIn("rds_instance_availability_unconfirmed", comparison["unknown_or_review"])
        for change in ({"DBInstanceArn": arn.replace(OWNER, "111111111111")},
                       {"DbiResourceId": "example-db"}, {"StorageEncrypted": "true"}):
            aws.describe_db_instances = lambda **kwargs: {"DBInstances": [{**row, **change}]}
            result = self.poll(aws, kinds=("rds_instance",), at=T2, profile=PROFILE)
            self.assertEqual(result["streams"]["aws_rds_instance"]["status"], "unavailable")
            self.assertEqual(result["bundle"]["batches"][0]["coverage"], "unknown")
        self.assertEqual(len(self.read("aws_rds_instance")), 1)

    def test_lambda_function_scope_and_privacy(self):
        aws = AWS()
        aws.clients["lambda"] = aws
        arn = f"arn:aws:lambda:{REGION}:{OWNER}:function:example"
        role = f"arn:aws:iam::{OWNER}:role/service-role/example"
        row = {"FunctionArn": arn, "FunctionName": "example", "Version": "$LATEST",
               "Runtime": "python3.12", "PackageType": "Zip", "Architectures": ["arm64"], "Role": role,
               "VpcConfig": {"VpcId": VPC["VpcId"], "SubnetIds": ["subnet-aaaaaaaa"],
                             "SecurityGroupIds": ["sg-aaaaaaaa"]},
               "Environment": {"Variables": {"TOKEN": "private-value"}}, "Description": "private-description"}
        pages = [{"Functions": [], "NextMarker": "lambda-cursor"}, {"Functions": [row]}]
        def describe(**kwargs):
            aws.calls.append(kwargs)
            return pages.pop(0)
        aws.list_functions = describe
        item = cr("lambda_function")
        item["status"]["ackResourceMetadata"]["arn"] = arn
        item["spec"] = {"name": "example", "runtime": "python3.11", "packageType": "Zip",
                        "architectures": ["arm64"], "role": role,
                        "vpcConfig": {"subnetIDs": ["subnet-aaaaaaaa"], "securityGroupIDs": ["sg-aaaaaaaa"]}}
        result = self.poll(aws, Kube([page(item)]), ("lambda_function",), profile=PROFILE)
        self.assertEqual(result["streams"]["aws_lambda_function"]["status"], "collected")
        self.assertEqual(aws.calls, [{"MaxItems": 50}, {"MaxItems": 50, "Marker": "lambda-cursor"}])
        current = self.read("comparison_lambda_function")[0]["current"]
        self.assertEqual(current["differing_fields"], ["runtime"])
        self.assertEqual(current["unknown_or_review"], [])
        self.assertEqual(result["bundle"]["batches"][0]["observations"][0]["asset"]["kind"], "cloud_compute")
        self.assertNotIn(b"private-value", self.db.read_bytes())
        self.assertNotIn(b"private-description", self.db.read_bytes())

    def test_lambda_function_rejects_foreign_role_and_qualified_arn(self):
        aws = AWS()
        aws.clients["lambda"] = aws
        arn = f"arn:aws:lambda:{REGION}:{OWNER}:function:example"
        row = {"FunctionArn": arn, "FunctionName": "example", "Version": "$LATEST",
               "VpcConfig": {"VpcId": "", "SubnetIds": [], "SecurityGroupIds": []}, "PackageType": "Image"}
        aws.list_functions = lambda **kwargs: {"Functions": [row]}
        item = cr("lambda_function")
        item["status"]["ackResourceMetadata"]["arn"] = arn
        item["spec"] = {"name": "example", "packageType": "Image",
                        "roleRef": {"from": {"name": "example-role"}}}
        self.poll(aws, Kube([page(item)]), ("lambda_function",), profile=PROFILE)
        current = self.read("aws_lambda_function")[0]["current"]
        self.assertEqual(current["vpc_attachment"], "not_configured")
        self.assertIn("execution_role_arn", self.read("comparison_lambda_function")[0]["current"]["unknown_or_review"])
        for change in ({"FunctionArn": arn + ":1"}, {"Version": "1"},
                       {"FunctionArn": arn.replace(OWNER, "111111111111")},
                       {"Role": "arn:aws:iam::111111111111:role/example"}):
            aws.list_functions = lambda **kwargs: {"Functions": [{**row, **change}]}
            result = self.poll(aws, kinds=("lambda_function",), at=T2, profile=PROFILE)
            self.assertEqual(result["streams"]["aws_lambda_function"]["status"], "unavailable")
            self.assertEqual(result["bundle"]["batches"][0]["coverage"], "unknown")
        self.assertEqual(len(self.read("aws_lambda_function")), 1)

    def test_iam_role_global_scope_and_policy_inventory(self):
        aws = AWS()
        aws.clients["iam"] = aws
        arn = f"arn:aws:iam::{OWNER}:role/service-role/example"
        managed = "arn:aws:iam::aws:policy/ReadOnlyAccess"
        boundary = f"arn:aws:iam::{OWNER}:policy/example-boundary"
        row = {"Arn": arn, "RoleName": "example", "RoleId": "AROAABCDEFGHIJKLMNOPQ",
               "MaxSessionDuration": 3600, "PermissionsBoundary": {"PermissionsBoundaryArn": boundary},
               "AssumeRolePolicyDocument": {"Statement": [{"Principal": {"AWS": "private-principal"}}]}}
        aws.list_roles = lambda **kwargs: {"Roles": [row], "IsTruncated": False}
        pages = [{"AttachedPolicies": [], "Marker": "policy-cursor", "IsTruncated": True},
                 {"AttachedPolicies": [{"PolicyArn": managed}], "IsTruncated": False}]
        def attached(**kwargs):
            aws.calls.append(kwargs)
            return pages.pop(0)
        aws.list_attached_role_policies = attached
        aws.list_role_policies = lambda **kwargs: {"PolicyNames": ["example-inline"], "IsTruncated": False}
        item = cr("iam_role")
        item["status"]["ackResourceMetadata"].update(arn=arn, region="aws-global")
        item["status"]["roleID"] = row["RoleId"]
        item["spec"] = {"name": "example", "maxSessionDuration": 7200, "permissionsBoundary": boundary,
                        "policies": [managed], "inlinePolicies": {"example-inline": "private-inline"}}
        result = self.poll(aws, Kube([page(item)]), ("iam_role",), profile=PROFILE)
        self.assertEqual(result["streams"]["aws_iam_role"]["status"], "collected")
        self.assertEqual(aws.calls[-1], {"RoleName": "example", "MaxItems": 100, "Marker": "policy-cursor"})
        comparison = self.read("comparison_iam_role")[0]["current"]
        self.assertEqual(comparison["differing_fields"], ["max_session_duration"])
        self.assertEqual(comparison["unknown_or_review"], ["effective_permissions_not_evaluated"])
        batch = result["bundle"]["batches"][0]
        self.assertEqual(batch["slice"], {"namespace": f"aws.{OWNER}.global", "kind": "service_identity"})
        self.assertNotIn(b"private-principal", self.db.read_bytes())
        self.assertNotIn(b"private-inline", self.db.read_bytes())

    def test_iam_role_incomplete_policy_listing_preserves_baseline(self):
        aws = AWS()
        aws.clients["iam"] = aws
        row = {"Arn": f"arn:aws:iam::{OWNER}:role/example", "RoleName": "example",
               "RoleId": "AROAABCDEFGHIJKLMNOPQ", "AssumeRolePolicyDocument": {"Statement": []}}
        aws.list_roles = lambda **kwargs: {"Roles": [row], "IsTruncated": False}
        aws.list_attached_role_policies = lambda **kwargs: {"AttachedPolicies": [], "IsTruncated": False}
        aws.list_role_policies = lambda **kwargs: {"PolicyNames": [], "IsTruncated": False}
        self.poll(aws, kinds=("iam_role",), profile=PROFILE)
        aws.list_attached_role_policies = lambda **kwargs: {"AttachedPolicies": [], "IsTruncated": True}
        result = self.poll(aws, kinds=("iam_role",), at=T2, profile=PROFILE)
        self.assertEqual(result["streams"]["aws_iam_role"]["status"], "unavailable")
        self.assertEqual(result["bundle"]["batches"][0]["coverage"], "unknown")
        row["Arn"] = row["Arn"].replace(OWNER, "111111111111")
        result = self.poll(aws, kinds=("iam_role",), at=T3, profile=PROFILE)
        self.assertEqual(result["streams"]["aws_iam_role"]["status"], "unavailable")
        self.assertEqual(len(self.read("aws_iam_role")), 1)

    def test_iam_role_requires_key_before_collection(self):
        aws = AWS()
        with self.assertRaises(ContractError):
            observe(CFG, self.db, None, aws=aws.clients, kinds=("iam_role",), clock=lambda: T1)

    def test_coobserved_aws_relationships_and_profile_permissions(self):
        aws = AWS()
        subnet = {"SubnetId": "subnet-aaaaaaaa", "OwnerId": OWNER, "VpcId": VPC["VpcId"],
                  "State": "available", "MapPublicIpOnLaunch": False}
        aws.describe_subnets = lambda **kwargs: {"Subnets": [subnet]}
        result = self.poll(aws, kinds=("vpc", "subnet"), profile=PROFILE)
        graph = reconcile(result["bundle"], PROFILE, T1)
        self.assertEqual(len(graph["relationships"]), 1)
        edge = graph["relationships"][0]
        self.assertEqual(edge["kind"], "depends_on")
        self.assertEqual(edge["from_key"]["native_id"], subnet["SubnetId"])
        self.assertEqual(edge["to_key"]["native_id"], VPC["VpcId"])
        self.assertEqual(edge["endpoint_status"], {"from": "observed_current", "to": "observed_current"})
        legacy = deepcopy(PROFILE)
        for source in legacy["sources"]:
            source["relationship_kinds"] = []
            source["relationship_targets"] = []
        aws.vpcs = [{"Vpcs": [VPC]}]
        result = self.poll(aws, kinds=("vpc", "subnet"), at=T2, profile=legacy)
        self.assertEqual(reconcile(result["bundle"], legacy, T2)["relationships"], [])
        aws.vpcs = [{"Vpcs": [dict(VPC, OwnerId="111111111111")]}]
        result = self.poll(aws, kinds=("vpc", "subnet"), at=T3, profile=PROFILE)
        self.assertEqual(reconcile(result["bundle"], PROFILE, T3)["relationships"], [])
        self.assertEqual(result["streams"]["aws_vpc"]["status"], "unavailable")

    def test_lambda_role_relationship_uses_unique_global_role_id(self):
        aws = AWS()
        aws.clients.update({"lambda": aws, "iam": aws})
        role = f"arn:aws:iam::{OWNER}:role/example"
        function = {"FunctionArn": f"arn:aws:lambda:{REGION}:{OWNER}:function:example",
                    "FunctionName": "example", "Version": "$LATEST", "Role": role}
        row = {"Arn": role, "RoleName": "example", "RoleId": "AROAABCDEFGHIJKLMNOPQ",
               "AssumeRolePolicyDocument": {"Statement": []}}
        aws.list_functions = lambda **kwargs: {"Functions": [function]}
        aws.list_roles = lambda **kwargs: {"Roles": [row], "IsTruncated": False}
        aws.list_attached_role_policies = lambda **kwargs: {"AttachedPolicies": [], "IsTruncated": False}
        aws.list_role_policies = lambda **kwargs: {"PolicyNames": [], "IsTruncated": False}
        result = self.poll(aws, kinds=("lambda_function", "iam_role"), profile=PROFILE)
        graph = reconcile(result["bundle"], PROFILE, T1)
        self.assertEqual(len(graph["relationships"]), 1)
        edge = graph["relationships"][0]
        self.assertEqual(edge["kind"], "authenticates_as")
        self.assertEqual(edge["to_key"]["native_id"], row["RoleId"])
        self.assertEqual(edge["to_key"]["namespace"], f"aws.{OWNER}.global")
        aws.list_roles = lambda **kwargs: {"Roles": [row, dict(row, RoleId="AROAABCDEFGHIJKLMNOPR")], "IsTruncated": False}
        result = self.poll(aws, kinds=("lambda_function", "iam_role"), at=T2, profile=PROFILE)
        self.assertEqual(reconcile(result["bundle"], PROFILE, T2)["relationships"], [])
        result = self.poll(aws, kinds=("lambda_function",), at=T3, profile=PROFILE)
        self.assertEqual(reconcile(result["bundle"], PROFILE, T3)["relationships"], [])

    def test_internet_gateway_transition_does_not_emit_dependency(self):
        aws = AWS()
        row = {"InternetGatewayId": "igw-aaaaaaaa", "OwnerId": OWNER,
               "Attachments": [{"VpcId": VPC["VpcId"], "State": "attaching"}]}
        aws.describe_internet_gateways = lambda **kwargs: {"InternetGateways": [row]}
        result = self.poll(aws, kinds=("vpc", "internet_gateway"), profile=PROFILE)
        self.assertEqual(reconcile(result["bundle"], PROFILE, T1)["relationships"], [])
        aws.vpcs = [{"Vpcs": [VPC]}]
        row["Attachments"][0]["State"] = "available"
        result = self.poll(aws, kinds=("vpc", "internet_gateway"), at=T2, profile=PROFILE)
        self.assertEqual(len(reconcile(result["bundle"], PROFILE, T2)["relationships"]), 1)
