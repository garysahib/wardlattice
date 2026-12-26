"""Compare namespaced ACK controller observations with scoped EC2 and S3 reads."""
import re
import json
from urllib.parse import unquote

from defense.change_monitor import ChangeFeed, MAX_ITEMS
from defense.collection_runtime import utc_now
from defense.deployment_changes import checked_scope, custom_snapshot, object_value, fingerprint
from defense.discovery import require, asset_id, reconcile, MAX_RELATIONSHIPS
from defense.engine import ContractError, digest
from defense.inventory_adapters import identifier

EC2_PREFIX = {"vpc": "vpc", "subnet": "subnet", "route_table": "rtb", "security_group": "sg", "internet_gateway": "igw", "nat_gateway": "nat"}
NETWORK_KINDS = set(EC2_PREFIX) | {"load_balancer"}
ACK = {"vpc": ("ec2.services.k8s.aws", "v1alpha1", "vpcs", "VPC"),
       "subnet": ("ec2.services.k8s.aws", "v1alpha1", "subnets", "Subnet"),
       "security_group": ("ec2.services.k8s.aws", "v1alpha1", "securitygroups", "SecurityGroup"),
       "internet_gateway": ("ec2.services.k8s.aws", "v1alpha1", "internetgateways", "InternetGateway"),
       "nat_gateway": ("ec2.services.k8s.aws", "v1alpha1", "natgateways", "NATGateway"),
       "load_balancer": ("elbv2.services.k8s.aws", "v1alpha1", "loadbalancers", "LoadBalancer"),
       "rds_instance": ("rds.services.k8s.aws", "v1alpha1", "dbinstances", "DBInstance"),
       "lambda_function": ("lambda.services.k8s.aws", "v1alpha1", "functions", "Function"),
       "iam_role": ("iam.services.k8s.aws", "v1alpha1", "roles", "Role"),
       "route_table": ("ec2.services.k8s.aws", "v1alpha1", "routetables", "RouteTable"),
       "bucket": ("s3.services.k8s.aws", "v1alpha1", "buckets", "Bucket")}
PAB = {"blockPublicACLs": "BlockPublicAcls", "ignorePublicACLs": "IgnorePublicAcls",
       "blockPublicPolicy": "BlockPublicPolicy", "restrictPublicBuckets": "RestrictPublicBuckets"}
CONDITIONS = {"ACK.ResourceSynced", "ACK.Terminal", "ACK.Recoverable", "ACK.Adopted", "Ready"}
TOPICS = ["environment_context", "control_evidence", "telemetry_coverage", "risk_assessment"]


def aws_scope(config):
    scope = checked_scope(config, "aws_environment", "account_id region cluster_uid namespace")
    require(re.fullmatch("[0-9]{12}", scope["account_id"]) and
            re.fullmatch("[a-z]{2}-[a-z]+-[0-9]+", scope["region"])
            and not scope["region"].startswith("cn-"), "unsupported_aws_scope")
    return scope


def aws_clients(scope, profile=None):
    import boto3
    from botocore.config import Config
    session = boto3.Session(profile_name=profile, region_name=scope["region"])
    settings = Config(connect_timeout=5, read_timeout=20, retries={"mode": "standard", "max_attempts": 2})
    return {service: session.client(service, config=settings) for service in ("sts", "ec2", "s3", "elbv2", "rds", "lambda", "iam")}


def _asset_kind(kind):
    if kind in NETWORK_KINDS:
        return "network_resource"
    if kind == "rds_instance":
        return "database"
    if kind == "lambda_function":
        return "cloud_compute"
    if kind == "iam_role":
        return "service_identity"
    return "storage"


def _namespace(scope, kind):
    return "aws." + scope["account_id"] + "." + ("global" if kind == "iam_role" else scope["region"])


def _identity(scope, kind, native):
    if kind == "load_balancer":
        arn_prefix = f"arn:aws:elasticloadbalancing:{scope['region']}:{scope['account_id']}:loadbalancer/"
        require(isinstance(native, str) and re.fullmatch(re.escape(arn_prefix) +
                r"(app|net|gwy)/[A-Za-z0-9-]{1,32}/[0-9a-f]{16}", native), "invalid_load_balancer_arn")
        pattern = re.escape(native)
    elif kind == "iam_role":
        pattern = r"AROA[A-Z0-9]{12,64}"
    elif kind == "lambda_function":
        arn_prefix = f"arn:aws:lambda:{scope['region']}:{scope['account_id']}:function:"
        pattern = re.escape(arn_prefix) + r"[A-Za-z0-9_-]{1,64}"
    elif kind == "rds_instance":
        pattern = r"db-[A-Za-z0-9]{8,64}"
    else:
        pattern = EC2_PREFIX[kind] + r"-(?:[0-9a-f]{8}|[0-9a-f]{17})" if kind in EC2_PREFIX else r"[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]"
    require(isinstance(native, str) and re.fullmatch(pattern, native), "invalid_aws_resource_id")
    return {"tenant_id": scope["tenant_id"], "namespace": _namespace(scope, kind),
            "kind": _asset_kind(kind), "native_id": native}


def _flags(values, direct=False):
    object_value(values)
    fields = {name: values.get(name if direct else cr) for cr, name in PAB.items()}
    require(all(type(v) is bool or (v is None and not direct) for v in fields.values()), "invalid_public_access_block")
    return fields


def _iam_token(result):
    truncated = result.get("IsTruncated")
    require(type(truncated) is bool, "invalid_iam_pagination")
    if truncated:
        token = result.get("Marker")
        require(isinstance(token, str) and 0 < len(token) <= 16384, "invalid_iam_cursor")
        return token
    require(result.get("Marker") in (None, ""), "invalid_iam_pagination")
    return None


def _aws_page(clients, scope, kind, token):
    if kind == "iam_role":
        kwargs = {"MaxItems": 100}
        if token:
            kwargs["Marker"] = token
        result = object_value(clients["iam"].list_roles(**kwargs))
        return result.get("Roles"), _iam_token(result)
    if kind == "lambda_function":
        kwargs = {"MaxItems": 50}
        if token:
            kwargs["Marker"] = token
        result = object_value(clients["lambda"].list_functions(**kwargs))
        return result.get("Functions"), result.get("NextMarker")
    if kind == "rds_instance":
        kwargs = {"MaxRecords": 100}
        if token:
            kwargs["Marker"] = token
        result = object_value(clients["rds"].describe_db_instances(**kwargs))
        return result.get("DBInstances"), result.get("Marker")
    if kind == "load_balancer":
        kwargs = {"PageSize": 100}
        if token:
            kwargs["Marker"] = token
        result = object_value(clients["elbv2"].describe_load_balancers(**kwargs))
        return result.get("LoadBalancers"), result.get("NextMarker")
    if kind == "nat_gateway":
        # DescribeNatGateways is account scoped and has no owner-id filter.
        kwargs = {"MaxResults": 100}
        if token:
            kwargs["NextToken"] = token
        result = object_value(clients["ec2"].describe_nat_gateways(**kwargs))
        return result.get("NatGateways"), result.get("NextToken")
    if kind in EC2_PREFIX:
        kwargs = {"MaxResults": 100, "Filters": [{"Name": "owner-id", "Values": [scope["account_id"]]}]}
        if token:
            kwargs["NextToken"] = token
        method, field = {"vpc": ("describe_vpcs", "Vpcs"), "subnet": ("describe_subnets", "Subnets"),
                         "security_group": ("describe_security_groups", "SecurityGroups"),
                         "internet_gateway": ("describe_internet_gateways", "InternetGateways"),
                         "route_table": ("describe_route_tables", "RouteTables")}[kind]
        result = object_value(getattr(clients["ec2"], method)(**kwargs))
        return result.get(field), result.get("NextToken")
    kwargs = {"BucketRegion": scope["region"], "MaxBuckets": 100}
    if token:
        kwargs["ContinuationToken"] = token
    result = object_value(clients["s3"].list_buckets(**kwargs))
    return result.get("Buckets"), result.get("ContinuationToken")


def _permission_fingerprint(secret, scope, asset, direction, permissions):
    """Fingerprint reported permission semantics, excluding descriptive metadata."""
    canonical = []
    for entry in permissions:
        rule = {"protocol": entry["IpProtocol"]}
        for field in ("FromPort", "ToPort"):
            value = entry.get(field)
            require(value is None or type(value) is int, "invalid_security_group_port")
            rule[field] = value
        for field, fields in (
            ("IpRanges", ("CidrIp",)),
            ("Ipv6Ranges", ("CidrIpv6",)),
            ("PrefixListIds", ("PrefixListId",)),
            ("UserIdGroupPairs", ("GroupId", "GroupName", "UserId", "VpcId", "VpcPeeringConnectionId")),
        ):
            peers = entry.get(field, [])
            require(isinstance(peers, list), "invalid_security_group_peers")
            values = []
            for peer in peers:
                object_value(peer)
                selected = {name: peer[name] for name in fields if name in peer}
                require(selected and all(isinstance(v, str) and v for v in selected.values()),
                        "invalid_security_group_peer")
                values.append(json.dumps(selected, sort_keys=True))
            rule[field] = sorted(set(values))
        canonical.append(json.dumps(rule, sort_keys=True))
    return fingerprint(secret, ["aws-security-group-v1", scope, asset, direction, sorted(set(canonical))])


def _nat_settings(scope, values, direct=False):
    """Project only reported identifiers and settings; omit addresses and messages."""
    fields = (("vpc_id", "VpcId", "vpcID", "vpc"),
              ("subnet_id", "SubnetId", "subnetID", "subnet"))
    data = {}
    for name, aws_field, ack_field, resource in fields:
        value = values.get(aws_field if direct else ack_field)
        data[name] = None if value is None else _identity(scope, resource, value)["native_id"]
    for name, aws_field, ack_field, allowed in (
        ("connectivity_type", "ConnectivityType", "connectivityType", ("public", "private")),
        ("availability_mode", "AvailabilityMode", "availabilityMode", ("regional", "zonal")),
    ):
        value = values.get(aws_field if direct else ack_field)
        require(value is None or value in allowed, "invalid_nat_gateway_setting")
        data[name] = value
    return data


def _network_ids(scope, resource, values):
    if values is None:
        return None
    require(isinstance(values, list) and len(values) <= MAX_ITEMS, "invalid_aws_network_list")
    return sorted({_identity(scope, resource, value)["native_id"] for value in values})


def _lb_settings(scope, values, direct=False):
    data = {}
    for name, aws_field, ack_field, allowed in (
        ("lb_type", "Type", "type", ("application", "network", "gateway")),
        ("scheme", "Scheme", "scheme", ("internal", "internet-facing")),
        ("ip_address_type", "IpAddressType", "ipAddressType", ("ipv4", "dualstack", "dualstack-without-public-ipv4")),
    ):
        value = values.get(aws_field if direct else ack_field)
        require(value is None or value in allowed, "invalid_load_balancer_setting")
        data[name] = value
    if direct:
        zones = values.get("AvailabilityZones")
        require(zones is None or isinstance(zones, list) and len(zones) <= MAX_ITEMS,
                "invalid_load_balancer_zones")
        subnets = None if zones is None else [object_value(zone).get("SubnetId") for zone in zones]
        groups = values.get("SecurityGroups")
    else:
        # Only compare explicitly enumerated IDs; references and mappings remain unresolved.
        subnets = values.get("subnets") if not (values.get("subnetRefs") or values.get("subnetMappings")) else None
        groups = values.get("securityGroups") if not values.get("securityGroupRefs") else None
    data["subnet_ids"] = _network_ids(scope, "subnet", subnets)
    data["security_group_ids"] = _network_ids(scope, "security_group", groups)
    return data


def _rds_arn_name(scope, arn):
    prefix = f"arn:aws:rds:{scope['region']}:{scope['account_id']}:db:"
    require(isinstance(arn, str) and re.fullmatch(re.escape(prefix) + r"[a-z][a-z0-9-]{0,62}", arn),
            "invalid_rds_instance_arn")
    return arn[len(prefix):]


def _rds_settings(scope, values, direct=False):
    data = {}
    for name, aws_field, ack_field in (
        ("publicly_accessible", "PubliclyAccessible", "publiclyAccessible"),
        ("storage_encrypted", "StorageEncrypted", "storageEncrypted"),
        ("multi_az", "MultiAZ", "multiAZ"),
        ("deletion_protection", "DeletionProtection", "deletionProtection"),
    ):
        value = values.get(aws_field if direct else ack_field)
        require(value is None or type(value) is bool, "invalid_rds_instance_flag")
        data[name] = value
    for name, aws_field, ack_field, pattern in (
        ("instance_identifier", "DBInstanceIdentifier", "dbInstanceIdentifier", r"[A-Za-z][A-Za-z0-9-]{0,62}"),
        ("engine", "Engine", "engine", r"[A-Za-z0-9][A-Za-z0-9-]{0,63}"),
    ):
        value = values.get(aws_field if direct else ack_field)
        require(value is None or isinstance(value, str) and re.fullmatch(pattern, value),
                "invalid_rds_instance_setting")
        data[name] = value.lower() if value is not None else None
    if direct:
        memberships = values.get("VpcSecurityGroups")
        require(memberships is None or isinstance(memberships, list) and len(memberships) <= MAX_ITEMS,
                "invalid_rds_security_groups")
        groups = None if memberships is None else [object_value(row).get("VpcSecurityGroupId") for row in memberships]
    else:
        groups = values.get("vpcSecurityGroupIDs") if not values.get("vpcSecurityGroupRefs") else None
    data["security_group_ids"] = _network_ids(scope, "security_group", groups)
    return data


def _lambda_settings(scope, values, direct=False):
    data = {}
    for name, aws_field, ack_field, pattern in (
        ("function_name", "FunctionName", "name", r"[A-Za-z0-9_-]{1,64}"),
        ("runtime", "Runtime", "runtime", r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}"),
    ):
        value = values.get(aws_field if direct else ack_field)
        require(value is None or isinstance(value, str) and re.fullmatch(pattern, value),
                "invalid_lambda_setting")
        data[name] = value
    package_type = values.get("PackageType" if direct else "packageType")
    require(package_type in (None, "Zip", "Image"), "invalid_lambda_package_type")
    data["package_type"] = package_type
    arch = values.get("Architectures" if direct else "architectures")
    require(arch is None or isinstance(arch, list) and len(arch) == 1 and arch[0] in ("x86_64", "arm64"),
            "invalid_lambda_architecture")
    data["architectures"] = arch
    role = values.get("Role" if direct else "role")
    if not direct and values.get("roleRef"):
        role = None
    role_prefix = f"arn:aws:iam::{scope['account_id']}:role/"
    require(role is None or isinstance(role, str) and re.fullmatch(re.escape(role_prefix) +
            r"[A-Za-z0-9+=,.@_/-]{1,512}", role), "invalid_lambda_role_arn")
    data["execution_role_arn"] = role
    vpc = object_value(values.get("VpcConfig" if direct else "vpcConfig", {}))
    if direct:
        parent = vpc.get("VpcId")
        data["vpc_id"] = None if parent in (None, "") else _identity(scope, "vpc", parent)["native_id"]
        data["vpc_attachment"] = "unknown" if parent is None else ("configured" if parent else "not_configured")
        subnets = vpc.get("SubnetIds")
        groups = vpc.get("SecurityGroupIds")
    else:
        subnets = vpc.get("subnetIDs") if not vpc.get("subnetRefs") else None
        groups = vpc.get("securityGroupIDs") if not vpc.get("securityGroupRefs") else None
    data["subnet_ids"] = _network_ids(scope, "subnet", subnets)
    data["security_group_ids"] = _network_ids(scope, "security_group", groups)
    return data


def _iam_role_name(scope, arn):
    prefix = f"arn:aws:iam::{scope['account_id']}:role/"
    require(isinstance(arn, str) and re.fullmatch(re.escape(prefix) + r"[A-Za-z0-9+=,.@_/-]{1,512}", arn),
            "invalid_iam_role_arn")
    name = arn.rsplit("/", 1)[1]
    require(re.fullmatch(r"[A-Za-z0-9+=,.@_-]{1,64}", name), "invalid_iam_role_name")
    return name


def _policy_arn(scope, arn):
    require(isinstance(arn, str) and re.fullmatch(
        r"arn:aws:iam::(?:aws|" + scope["account_id"] + r"):policy/[A-Za-z0-9+=,.@_/-]{1,512}", arn),
        "invalid_iam_policy_arn")
    return arn


def _iam_list(client, method, field, role_name):
    items, seen, token = [], set(), None
    for _ in range(64):
        kwargs = {"RoleName": role_name, "MaxItems": 100}
        if token:
            kwargs["Marker"] = token
        result = object_value(getattr(client, method)(**kwargs))
        rows = result.get(field)
        require(isinstance(rows, list) and len(rows) <= 100 and len(items) + len(rows) <= MAX_ITEMS,
                "invalid_iam_role_policy_page")
        items.extend(rows)
        token = _iam_token(result)
        if token is None:
            return items
        require(token not in seen, "iam_cursor_cycle")
        seen.add(token)
    raise ContractError("iam_policy_page_limit")


def _policy_name(value):
    require(isinstance(value, str) and re.fullmatch(r"[A-Za-z0-9+=,.@_-]{1,128}", value),
            "invalid_iam_policy_name")
    return value


def _direct_item(clients, scope, kind, item, secret=None):
    object_value(item)
    if kind == "vpc":
        require(item.get("OwnerId") == scope["account_id"], "vpc_owner_mismatch")
        key = _identity(scope, kind, item.get("VpcId"))
        require(item.get("State") in ("pending", "available") and type(item.get("IsDefault")) is bool
                and item.get("InstanceTenancy") in ("default", "dedicated", "host"), "invalid_vpc_status")
        data = {"state": item["State"], "is_default": item["IsDefault"], "tenancy": item["InstanceTenancy"]}
    elif kind == "subnet":
        require(item.get("OwnerId") == scope["account_id"], "subnet_owner_mismatch")
        key = _identity(scope, kind, item.get("SubnetId"))
        parent = _identity(scope, "vpc", item.get("VpcId"))
        require(item.get("State") in ("pending", "available") and type(item.get("MapPublicIpOnLaunch")) is bool,
                "invalid_subnet_status")
        data = {"state": item["State"], "vpc_id": parent["native_id"],
                "map_public_ip_on_launch": item["MapPublicIpOnLaunch"]}
    elif kind == "security_group":
        require(item.get("OwnerId") == scope["account_id"], "security_group_owner_mismatch")
        key = _identity(scope, kind, item.get("GroupId"))
        data = {"vpc_id": _identity(scope, "vpc", item.get("VpcId"))["native_id"]}
        for direction, field in (("ingress", "IpPermissions"), ("egress", "IpPermissionsEgress")):
            permissions = item.get(field)
            require(isinstance(permissions, list) and all(
                isinstance(entry, dict) and isinstance(entry.get("IpProtocol"), str)
                and entry["IpProtocol"] for entry in permissions), "invalid_security_group_permissions")
            data[direction + "_permission_count"] = len(permissions)
            data[direction + "_permission_fingerprint"] = _permission_fingerprint(secret, scope, key, direction, permissions)
    elif kind == "iam_role":
        name = _iam_role_name(scope, item.get("Arn"))
        require(item.get("RoleName") == name, "iam_role_name_mismatch")
        key = _identity(scope, kind, item.get("RoleId"))
        boundary = object_value(item.get("PermissionsBoundary", {})).get("PermissionsBoundaryArn")
        duration = item.get("MaxSessionDuration")
        require(duration is None or type(duration) is int and 3600 <= duration <= 43200,
                "invalid_iam_session_duration")
        trust = item.get("AssumeRolePolicyDocument")
        if isinstance(trust, str):
            try:
                trust = json.loads(trust)
            except json.JSONDecodeError:
                trust = json.loads(unquote(trust))
        object_value(trust)
        client = clients["iam"]
        managed = _iam_list(client, "list_attached_role_policies", "AttachedPolicies", name)
        inline = _iam_list(client, "list_role_policies", "PolicyNames", name)
        data = {"role_arn": item["Arn"], "max_session_duration": duration,
                "permissions_boundary_arn": None if boundary is None else _policy_arn(scope, boundary),
                "managed_policy_arns": sorted({_policy_arn(scope, object_value(row).get("PolicyArn")) for row in managed}),
                "inline_policy_names": sorted({_policy_name(value) for value in inline}),
                "trust_policy_fingerprint": fingerprint(secret, ["iam-trust-v1", key, trust])}
    elif kind == "lambda_function":
        key = _identity(scope, kind, item.get("FunctionArn"))
        data = _lambda_settings(scope, item, direct=True)
        require(data["function_name"] == key["native_id"].rsplit(":", 1)[1] and
                item.get("Version") in (None, "$LATEST"), "lambda_function_identity_mismatch")
    elif kind == "rds_instance":
        arn_name = _rds_arn_name(scope, item.get("DBInstanceArn"))
        key = _identity(scope, kind, item.get("DbiResourceId"))
        data = _rds_settings(scope, item, direct=True)
        require(data["instance_identifier"] == arn_name, "rds_instance_identifier_mismatch")
        subnet_group = object_value(item.get("DBSubnetGroup", {}))
        parent = subnet_group.get("VpcId")
        data["vpc_id"] = None if parent is None else _identity(scope, "vpc", parent)["native_id"]
        state = item.get("DBInstanceStatus")
        require(state is None or isinstance(state, str) and re.fullmatch(r"[a-z][a-z0-9-]{0,63}", state),
                "invalid_rds_instance_status")
        data["availability"] = "unknown" if state is None else ("available" if state == "available" else "other")
    elif kind == "load_balancer":
        key = _identity(scope, kind, item.get("LoadBalancerArn"))
        data = _lb_settings(scope, item, direct=True)
        type_segment = key["native_id"].split(":loadbalancer/")[1].split("/")[0]
        require(data["lb_type"] == {"app": "application", "net": "network", "gwy": "gateway"}[type_segment],
                "load_balancer_type_mismatch")
        parent = item.get("VpcId")
        data["vpc_id"] = None if parent is None else _identity(scope, "vpc", parent)["native_id"]
        state = object_value(item.get("State", {})).get("Code")
        require(state in (None, "active", "provisioning", "active_impaired", "failed"),
                "invalid_load_balancer_state")
        data["state"] = state
    elif kind == "nat_gateway":
        key = _identity(scope, kind, item.get("NatGatewayId"))
        state = item.get("State")
        require(state in ("pending", "failed", "available", "deleting", "deleted"), "invalid_nat_gateway_state")
        data = _nat_settings(scope, item, direct=True)
        data["state"] = state
    elif kind == "internet_gateway":
        require(item.get("OwnerId") == scope["account_id"], "internet_gateway_owner_mismatch")
        key = _identity(scope, kind, item.get("InternetGatewayId"))
        attachments = item.get("Attachments")
        require(isinstance(attachments, list) and len(attachments) <= 1,
                "invalid_internet_gateway_attachments")
        if attachments:
            attachment = object_value(attachments[0])
            parent = _identity(scope, "vpc", attachment.get("VpcId"))
            state = attachment.get("State")
            require(state in ("available", "attached", "attaching", "detaching", "detached"),
                    "invalid_internet_gateway_attachment_state")
            data = {"vpc_id": parent["native_id"], "attachment_state": state}
        else:
            data = {"vpc_id": None, "attachment_state": "detached"}
    elif kind == "route_table":
        require(item.get("OwnerId") == scope["account_id"], "route_table_owner_mismatch")
        key = _identity(scope, kind, item.get("RouteTableId"))
        parent = _identity(scope, "vpc", item.get("VpcId"))
        data = {"vpc_id": parent["native_id"]}
    else:
        require(item.get("BucketRegion") == scope["region"], "bucket_region_mismatch")
        key = _identity(scope, kind, item.get("Name"))
        try:
            config = clients["s3"].get_public_access_block(Bucket=key["native_id"], ExpectedBucketOwner=scope["account_id"])
        except Exception as exc:
            error = getattr(exc, "response", {})
            missing = error.get("Error", {}).get("Code") == "NoSuchPublicAccessBlockConfiguration"
            data = {"block_status": "configuration_absent" if missing else "unavailable", "flags": None}
        else:
            data = {"block_status": "observed", "flags": _flags(config["PublicAccessBlockConfiguration"], True)}
    return {"asset": key, "resource_kind": kind, "environment": scope["environment"], **data}


def direct_snapshot(clients, scope, kind, secret=None):
    service = {"load_balancer": "elbv2", "rds_instance": "rds", "lambda_function": "lambda", "iam_role": "iam"}.get(kind, "ec2" if kind in EC2_PREFIX else "s3")

    def verify():
        identity = clients["sts"].get_caller_identity()
        require(identity.get("Account") == scope["account_id"] and
                (kind == "iam_role" or clients[service].meta.region_name == scope["region"]), "aws_authority_mismatch")

    verify()
    items, seen, token = {}, set(), None
    for _ in range(64):
        rows, token = _aws_page(clients, scope, kind, token)
        require(isinstance(rows, list) and len(rows) <= 100 and len(rows) + len(items) <= MAX_ITEMS,
                "invalid_aws_inventory_page")
        for row in rows:
            record = _direct_item(clients, scope, kind, row, secret)
            aid = asset_id(record["asset"])
            require(aid not in items, "duplicate_aws_resource")
            items[aid] = record
        if token is None:
            verify()
            return items
        require(isinstance(token, str) and 0 < len(token) <= 16384 and token not in seen, "aws_cursor_cycle")
        seen.add(token)
    raise ContractError("aws_environment_page_limit")


def _controller(item, scope, kind, key):
    status = object_value(item.get("status", {}))
    metadata = object_value(status.get("ackResourceMetadata", {}))
    spec = object_value(item.get("spec"))
    owner, region = metadata.get("ownerAccountID"), metadata.get("region")
    valid_region = region in (None, scope["region"]) or (kind == "iam_role" and region in ("", "aws-global", "us-east-1"))
    require(owner in (None, scope["account_id"]) and valid_region
            and metadata.get("partition") in (None, "aws"), "ack_authority_mismatch")
    conditions = status.get("conditions", [])
    require(isinstance(conditions, list) and len(conditions) <= 128, "invalid_ack_conditions")
    states = {}
    for condition in conditions:
        name = object_value(condition).get("type")
        if name in CONDITIONS:
            require(name not in states and condition.get("status") in ("True", "False", "Unknown"),
                    "invalid_ack_condition")
            states[name] = condition["status"]
    record = {"resource_kind": kind, "controller_name": identifier(item["metadata"].get("name"), "native_id"),
              "conditions": states, "spec_fingerprint": fingerprint(key, spec), "asset": None,
              "deletion_requested": bool(item["metadata"].get("deletionTimestamp"))}
    if kind == "vpc":
        native = status.get("vpcID")
        require(status.get("ownerID") in (None, scope["account_id"]), "ack_vpc_owner_mismatch")
        require(spec.get("instanceTenancy") in (None, "default", "dedicated", "host"), "invalid_ack_tenancy")
        require(status.get("state") in (None, "available", "pending"), "invalid_ack_state")
        record.update(tenancy=spec.get("instanceTenancy"), reported_state=status.get("state"))
        if native and metadata.get("arn"):
            require(metadata["arn"] == f'arn:aws:ec2:{region}:{owner}:vpc/{native}' or not (region and owner),
                    "ack_vpc_arn_mismatch")
    elif kind == "subnet":
        native = status.get("subnetID")
        require(status.get("ownerID") in (None, scope["account_id"]), "ack_subnet_owner_mismatch")
        desired = spec.get("mapPublicIPOnLaunch")
        require(desired is None or type(desired) is bool, "invalid_ack_subnet_flag")
        parent = spec.get("vpcID")
        if parent is not None:
            _identity(scope, "vpc", parent)
        record.update(vpc_id=parent, map_public_ip_on_launch=desired)
        if native and metadata.get("arn") and owner and region:
            require(metadata["arn"] == f"arn:aws:ec2:{region}:{owner}:subnet/{native}", "ack_subnet_arn_mismatch")
    elif kind == "iam_role":
        native = status.get("roleID")
        arn = metadata.get("arn")
        if arn is not None:
            _iam_role_name(scope, arn)
        else:
            native = None
        managed = spec.get("policies") if not spec.get("policyRefs") else None
        require(managed is None or isinstance(managed, list) and len(managed) <= MAX_ITEMS,
                "invalid_ack_iam_policies")
        inline = spec.get("inlinePolicies")
        require(inline is None or isinstance(inline, dict) and len(inline) <= MAX_ITEMS,
                "invalid_ack_iam_inline_policies")
        boundary = spec.get("permissionsBoundary") if not spec.get("permissionsBoundaryRef") else None
        duration = spec.get("maxSessionDuration")
        require(duration is None or type(duration) is int and 3600 <= duration <= 43200,
                "invalid_iam_session_duration")
        record.update(role_arn=arn, max_session_duration=duration,
                      permissions_boundary_arn=None if boundary is None else _policy_arn(scope, boundary),
                      managed_policy_arns=None if managed is None else sorted({_policy_arn(scope, value) for value in managed}),
                      inline_policy_names=None if inline is None else sorted(_policy_name(name) for name in inline))
    elif kind == "lambda_function":
        native = metadata.get("arn")
        record.update(_lambda_settings(scope, spec))
    elif kind == "rds_instance":
        native = status.get("dbiResourceID")
        arn = metadata.get("arn")
        if arn is not None:
            _rds_arn_name(scope, arn)
        else:
            native = None
        record.update(_rds_settings(scope, spec))
        subnet_group = object_value(status.get("dbSubnetGroup", {}))
        parent = subnet_group.get("vpcID")
        record["vpc_id"] = None if parent is None else _identity(scope, "vpc", parent)["native_id"]
    elif kind == "load_balancer":
        native = metadata.get("arn")
        record.update(_lb_settings(scope, spec))
        parent = status.get("vpcID")
        record["vpc_id"] = None if parent is None else _identity(scope, "vpc", parent)["native_id"]
    elif kind == "nat_gateway":
        native = status.get("natGatewayID")
        record.update(_nat_settings(scope, spec))
        if native and metadata.get("arn") and owner and region:
            require(metadata["arn"] == f"arn:aws:ec2:{region}:{owner}:natgateway/{native}",
                    "ack_nat_gateway_arn_mismatch")
    elif kind == "internet_gateway":
        native = status.get("internetGatewayID")
        require(status.get("ownerID") in (None, scope["account_id"]), "ack_internet_gateway_owner_mismatch")
        parent = spec.get("vpc")
        if parent is not None:
            _identity(scope, "vpc", parent)
        record["vpc_id"] = parent
        if native and metadata.get("arn") and owner and region:
            require(metadata["arn"] == f"arn:aws:ec2:{region}:{owner}:internet-gateway/{native}",
                    "ack_internet_gateway_arn_mismatch")
    elif kind in ("route_table", "security_group"):
        resource, id_field = ("route-table", "routeTableID") if kind == "route_table" else ("security-group", "id")
        native = status.get(id_field)
        require(status.get("ownerID") in (None, scope["account_id"]), f"ack_{kind}_owner_mismatch")
        parent = spec.get("vpcID")
        if parent is not None:
            _identity(scope, "vpc", parent)
        record["vpc_id"] = parent
        if native and metadata.get("arn") and owner and region:
            require(metadata["arn"] == f"arn:aws:ec2:{region}:{owner}:{resource}/{native}",
                    f"ack_{kind}_arn_mismatch")
    else:
        native = spec.get("name")
        record["flags"] = _flags(spec.get("publicAccessBlock", {}))
        arn = metadata.get("arn")
        if arn and native:
            require(arn == "arn:aws:s3:::" + native, "ack_bucket_arn_mismatch")
        if not arn:
            native = None
    if owner and (region or kind == "iam_role") and native:
        record["asset"] = _identity(scope, kind, native)
    return record


def compare_signals(controllers, cloud):
    """Compare only co-observed exact resource keys, retaining uncertainty."""
    results = {}
    for uid, cr in controllers.items():
        aid = asset_id(cr["asset"]) if cr["asset"] else None
        observation = cloud.get(aid) if aid else None
        differences = []
        unresolved = []
        if not aid:
            unresolved.append("controller_identity_incomplete")
        elif observation is None:
            unresolved.append("direct_resource_not_observed")
        elif cr["resource_kind"] == "vpc":
            for field, actual in (("tenancy", "tenancy"), ("reported_state", "state")):
                if cr[field] is None:
                    unresolved.append(field)
                elif cr[field] != observation[actual]:
                    differences.append(field)
        elif cr["resource_kind"] == "subnet":
            for field in ("vpc_id", "map_public_ip_on_launch"):
                if cr[field] is None:
                    unresolved.append(field)
                elif cr[field] != observation[field]:
                    differences.append(field)
        elif cr["resource_kind"] == "iam_role":
            for field in ("role_arn", "max_session_duration", "permissions_boundary_arn",
                          "managed_policy_arns", "inline_policy_names"):
                if cr[field] is None or (observation[field] is None and field != "permissions_boundary_arn"):
                    unresolved.append(field)
                elif cr[field] != observation[field]:
                    differences.append(field)
            unresolved.append("effective_permissions_not_evaluated")
        elif cr["resource_kind"] == "lambda_function":
            for field in ("function_name", "runtime", "package_type", "architectures", "execution_role_arn",
                          "subnet_ids", "security_group_ids"):
                if cr[field] is None or observation[field] is None:
                    unresolved.append(field)
                elif cr[field] != observation[field]:
                    differences.append(field)
        elif cr["resource_kind"] == "rds_instance":
            for field in ("instance_identifier", "engine", "publicly_accessible", "storage_encrypted",
                          "multi_az", "deletion_protection", "vpc_id", "security_group_ids"):
                if cr[field] is None or observation[field] is None:
                    unresolved.append(field)
                elif cr[field] != observation[field]:
                    differences.append(field)
            if observation["availability"] != "available":
                unresolved.append("rds_instance_availability_unconfirmed")
        elif cr["resource_kind"] == "load_balancer":
            for field in ("lb_type", "scheme", "ip_address_type", "vpc_id", "subnet_ids", "security_group_ids"):
                if cr[field] is None or observation[field] is None:
                    unresolved.append(field)
                elif cr[field] != observation[field]:
                    differences.append(field)
            if observation["state"] != "active":
                unresolved.append("load_balancer_state_not_active")
        elif cr["resource_kind"] == "nat_gateway":
            for field in ("vpc_id", "subnet_id", "connectivity_type", "availability_mode"):
                if field == "subnet_id" and cr[field] is None and observation["availability_mode"] == "regional":
                    continue
                if cr[field] is None or observation[field] is None:
                    unresolved.append(field)
                elif cr[field] != observation[field]:
                    differences.append(field)
            if observation["state"] != "available":
                unresolved.append("nat_gateway_state_not_available")
        elif cr["resource_kind"] == "internet_gateway":
            if cr["vpc_id"] is None:
                unresolved.append("vpc_id")
            elif observation["attachment_state"] not in ("available", "attached", "detached"):
                unresolved.append("attachment_transition")
            elif observation["attachment_state"] == "detached" or cr["vpc_id"] != observation["vpc_id"]:
                differences.append("vpc_id")
        elif cr["resource_kind"] in ("route_table", "security_group"):
            if cr["vpc_id"] is None:
                unresolved.append("vpc_id")
            elif cr["vpc_id"] != observation["vpc_id"]:
                differences.append("vpc_id")
        elif observation["flags"] is None:
            unresolved.append(observation["block_status"])
        else:
            for field, desired in cr["flags"].items():
                if desired is None:
                    unresolved.append(field)
                elif desired != observation["flags"][field]:
                    differences.append(field)
        if cr["conditions"].get("ACK.ResourceSynced") != "True":
            unresolved.append("controller_sync_unconfirmed")
        if any(cr["conditions"].get(f) == "True" for f in ("ACK.Terminal", "ACK.Recoverable")):
            unresolved.append("controller_error_reported")
        results[uid] = {"asset_id": aid, "differing_fields": sorted(differences),
                        "unknown_or_review": sorted(unresolved), "control_effectiveness_verified": False}
    return results


def _aws_relationships(scope, source, rows, streams, remaining):
    """Join only exact, co-observed direct identities permitted by the profile."""
    allowed_kinds = set(source["relationship_kinds"])
    allowed_targets = {(target["namespace"], target["kind"]) for target in source["relationship_targets"]}
    links = []
    role_by_arn = {}
    for row in streams.get("aws_iam_role", {}).values():
        role_by_arn.setdefault(row["role_arn"], []).append(row["asset"])

    def add(origin, target, kind):
        if kind not in allowed_kinds or (target["namespace"], target["kind"]) not in allowed_targets:
            return
        require(len(links) < remaining, "too_many_discovery_relationships")
        links.append({"from": origin, "to": target, "kind": kind})

    for row in rows.values():
        # Attachment and configuration references indicate dependency, not traffic paths.
        targets = []
        if row.get("vpc_id") and (row["resource_kind"] != "internet_gateway" or
                                  row.get("attachment_state") in ("available", "attached")):
            targets.append(("vpc", row["vpc_id"]))
        if row.get("subnet_id"):
            targets.append(("subnet", row["subnet_id"]))
        targets.extend(("subnet", value) for value in row.get("subnet_ids") or [])
        targets.extend(("security_group", value) for value in row.get("security_group_ids") or [])
        for resource, native in sorted(set(targets)):
            target = _identity(scope, resource, native)
            if asset_id(target) in streams.get("aws_" + resource, {}):
                add(row["asset"], target, "depends_on")
        if row["resource_kind"] == "lambda_function":
            matches = role_by_arn.get(row.get("execution_role_arn"), [])
            if len(matches) == 1:
                add(row["asset"], matches[0], "authenticates_as")
    return sorted(links, key=lambda link: (asset_id(link["from"]), asset_id(link["to"]), link["kind"]))


def _bundle(scope, profile, streams, kinds, at):
    """Project direct observations into the existing discovery graph contract."""
    tenant = scope["tenant_id"]
    require(profile["tenant_id"] == tenant, "aws_profile_scope_mismatch")
    batches = []
    remaining = MAX_RELATIONSHIPS
    for kind in kinds:
        stream = "aws_" + kind
        source = "aws-direct-" + kind
        bound = next((s for s in profile["sources"] if s["source_id"] == source and
                      s["source_kind"] == "cloud_control_plane"), None)
        require(bound is not None, "aws_source_not_bound")
        sl = {"namespace": _namespace(scope, kind), "kind": _asset_kind(kind)}
        rows = streams.get(stream, {})
        relationships = _aws_relationships(scope, bound, rows, streams, remaining)
        remaining -= len(relationships)
        batch = digest([scope, stream, at, rows, relationships])
        for link in relationships:
            link.update(observed_at=at, evidence_id="rel-" + digest([batch, link]))
        observations = []
        for aid, row in sorted(rows.items()):
            observations.append({"asset": row["asset"], "observed_at": at,
                "evidence_id": "obs-" + digest([batch, aid]),
                "attributes": {"environment": scope["environment"], "lifecycle": "unknown",
                               "criticality": "unknown", "network_exposure": "unknown"}})
        batches.append({"batch_id": "batch-" + batch, "tenant_id": tenant, "source_id": source,
                        "slice": sl, "collected_at": at, "coverage": "complete" if stream in streams else "unknown",
                        "coverage_evidence_id": "coverage-" + batch, "asset_count": len(rows),
                        "observations": observations, "relationship_count": len(relationships), "relationships": relationships})
    bundle = {"record_type": "discovery_bundle", "contract_version": "1.0",
              "tenant_id": tenant, "bundle_id": "aws-" + digest(batches), "batches": batches}
    reconcile(bundle, profile, at)
    return bundle


def observe(config, path, key, kube=None, aws=None, kinds=("vpc", "bucket"), clock=utc_now, profile=None):
    scope = aws_scope(config)
    require(kube is not None or aws is not None, "enable_observer")
    require(kinds and len(set(kinds)) == len(kinds) and set(kinds) <= set(ACK), "unsupported_aws_kind")
    if profile is not None:
        require(aws is not None, "aws_profile_requires_direct")
        _bundle(scope, profile, {}, kinds, clock())
    if kube is not None or (aws is not None and set(kinds) & {"security_group", "iam_role"}):
        fingerprint(key, None)
    at = clock()
    streams, reports = {}, {}
    for kind in kinds:
        controller, direct = "ack_" + kind, "aws_" + kind
        if kube is not None:
            try:
                streams[controller] = custom_snapshot(kube, scope, ACK[kind],
                    lambda item: _controller(item, scope, kind, key))
            except Exception:
                reports[controller] = {"status": "unavailable", "changes": 0}
        if aws is not None:
            try:
                streams[direct] = direct_snapshot(aws, scope, kind, key)
            except Exception:
                reports[direct] = {"status": "unavailable", "changes": 0}
        if controller in streams and direct in streams:
            streams["comparison_" + kind] = compare_signals(streams[controller], streams[direct])
        elif kube is not None and aws is not None:
            reports["comparison_" + kind] = {"status": "unavailable", "changes": 0}
    extra = {"bundle": _bundle(scope, profile, streams, kinds, at)} if profile is not None else {}
    with ChangeFeed(path, scope) as feed, feed.transaction():
        for name, rows in streams.items():
            changes = feed.snapshot(name, at, rows, TOPICS)
            denied = sum(r.get("block_status") == "unavailable" for r in rows.values())
            reports[name] = {"observed": len(rows), "changes": changes, "unavailable_controls": denied,
                             "status": "partial" if denied else "collected"}
    return {**extra, "streams": reports, "observed_at": at, "live_authorization": False,
            "enterprise_visibility": "not_established"}
