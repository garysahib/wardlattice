# AWS environment signals from ACK and AWS APIs

Wardlattice can poll AWS Controllers for Kubernetes (ACK), AWS APIs, or both in one run. This experimental connector covers VPCs, general-purpose S3 buckets, and opt-in subnets, route tables, security groups, internet gateways, NAT gateways, ELBv2 load balancers, RDS DB instances, Lambda functions and IAM roles. Use the [EC2 instance collector](live-inventory.md) for EC2 compute inventory. Plan and deployment changes are described in [Argo CD and Terraform](deployment-changes.md).

## Scope and credentials

Use one protected ledger per tenant, environment, AWS account, commercial region, Kubernetes cluster UID and namespace. Start from [config.json](aws_examples/config.json). The environment is an operator assertion. The cluster marker is the kube-system namespace UID. Reserve a distinct scope with stable placeholder cluster and namespace IDs for AWS-only collection. Use an externally scheduled observer on trusted hosts. Retain collection reports to detect stale or failed cycles. Configure source credentials outside the repository.

- ACK requires a reviewed Kubernetes Python client and a verified context. Allow get on the kube-system namespace marker and namespaced list on vpcs.ec2.services.k8s.aws and/or buckets.s3.services.k8s.aws. Grant only the selected resource types. The observer never creates or reconciles a custom resource. Set WARDLATTICE_FINGERPRINT_KEY to a stable random secret of at least 32 bytes for keyed spec fingerprints.
- Direct reads require an operator-reviewed boto3/botocore version supporting regional paginated S3 ListBuckets. Use workload credentials or a trusted profile. The calls are STS GetCallerIdentity, EC2 DescribeVpcs, S3 ListBuckets and S3 GetPublicAccessBlock. Scope access to the selected services, account and in-scope buckets. IAM actions for S3 are s3:ListAllMyBuckets and s3:GetBucketPublicAccessBlock. Use trusted SDK endpoints and verified TLS. A limited role can produce incomplete observations.
- Both collector modes require a config and a local database on a protected host. The optional [discovery profile](aws_examples/profile.json) binds direct resources to cloud-control-plane source IDs and namespaces. Replace the synthetic tenant, account and region in both files. A complete coverage claim covers the configured list operation only.

## Run

```sh
# Compare both authorities. Remove --aws for ACK alone or --kube-context for AWS alone.
python scripts/aws_environment.py --config config.json --database env.db --aws --kube-context production

# Limit to one resource kind and emit a validated inventory bundle with the report.
python scripts/aws_environment.py --config config.json --database env.db --aws --kind vpc --discovery-profile profile.json

# Read up to 100 durable review records after the last checkpoint.
python scripts/aws_environment.py --config config.json --database env.db --after 0
```

The optional bundle field can be passed to the existing discovery pipeline with the same profile. Only direct list results become graph observations. Profile-authorized relationships join exact identities co-observed by direct collectors in the same cycle, as described below. AWS native identifiers use the account and region namespace and the network_resource or storage asset kind. No public exposure or asset criticality is inferred. ACK custom resources retain their Kubernetes UIDs, controller conditions, desired spec fingerprints, selected settings and scoped AWS identity where available.

## Interpret results

Each complete list advances only its own baseline. A failed list preserves prior observations. A partial S3 control read leaves the bucket visible with an explicit unavailable status. Nonzero collector exit requires operator attention. Distinct resource versions, missing pages, duplicate identities, identity changes and mismatched owners or regions invalidate affected lists. Unavailable stream reports are deliberately sanitized. A first successful listing queues new observations. Identical subsequent observations produce no new reviews. A missing resource requires investigation. It never establishes retirement.

In a dual-source poll, comparisons use exact account, region and native identity from the same collection attempt. VPC checks compare tenancy and controller-reported state. S3 compares the four explicitly requested bucket public access block flags to the direct bucket configuration. Missing identity, unspecified flags, absent configuration, unsynced or failed controllers and unobserved direct resources remain unresolved. Account-level restrictions, policies and effective public access are outside this comparison. A discrepancy may reflect normal controller convergence. Neither source is an atomic snapshot of the other.

Persist the next_after offset after processing. The feed stores scoped identifiers and control settings. It omits arbitrary annotations, tags, error messages and raw specs. Use a separate protected audit sink for operational evidence. Validate SDK compatibility, IAM, Kubernetes RBAC and throughput in a controlled pilot. The tests use injected synthetic clients.

[ACK VPC](https://aws-controllers-k8s.github.io/community/reference/ec2/v1alpha1/vpc/) · [ACK Bucket](https://aws-controllers-k8s.github.io/community/reference/s3/v1alpha1/bucket/) · [EC2 DescribeVpcs](https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_DescribeVpcs.html) · [ListBuckets](https://docs.aws.amazon.com/AmazonS3/latest/API/API_ListBuckets.html) · [GetPublicAccessBlock](https://docs.aws.amazon.com/AmazonS3/latest/API/API_GetPublicAccessBlock.html)

## Subnet discovery (experimental)

Select `--kind subnet` explicitly; defaults remain unchanged. Grant EC2 DescribeSubnets and/or namespaced list on subnets.ec2.services.k8s.aws. The existing account/region checks, pagination and change ledger are reused. Subnet observations retain parent VPC ID and public-IP-on-launch setting; these are not proof of internet reachability. The parent ID is recorded in evidence and can become a dependency edge when the parent is co-observed and the profile permits it. ACK comparisons use explicit desired settings only; missing values remain unknown. The example profile includes the subnet source. Synthetic tests are provided; live SDK and ACK compatibility are not verified.

## Route table inventory (experimental)

Opt in with `--kind route_table`. Requires EC2 DescribeRouteTables and/or namespaced list on routetables.ec2.services.k8s.aws. Records exact route table and parent VPC identities and compares explicitly declared VPC association. Does not evaluate routes, implicit subnet associations, reachability or control effectiveness. Live SDK and ACK compatibility remain unverified.

## Security group discovery (experimental)

Opt in with `--kind security_group`. Direct collection needs `ec2:DescribeSecurityGroups` and uses the existing account and region checks. ACK collection needs permission to list namespaced `securitygroups.ec2.services.k8s.aws` (v1alpha1). Compare only the explicit desired VPC ID against the observed parent for an exact group identity. An unresolved VPC reference remains unknown.

Direct observations count ingress and egress permission entries and retain scoped HMAC fingerprints of reported rule fields without storing rule bodies. For AWS-only security group collection, set WARDLATTICE_FINGERPRINT_KEY to a stable random secret of at least 32 bytes, just as for ACK. Key rotation or introducing fingerprints into an existing ledger can generate a one-time change. Fingerprints establish neither semantic rule equivalence nor reachability. Missing or malformed permission lists yield unknown coverage.


## Internet gateway discovery (experimental)

Opt in with `--kind internet_gateway`. Direct collection requires `ec2:DescribeInternetGateways`; ACK requires namespaced list on `internetgateways.ec2.services.k8s.aws`. Direct evidence records the scoped gateway identity, VPC ID and observed attachment state. Empty attachments indicate a detached gateway, while malformed or missing attachment lists invalidate that snapshot. Compare the explicit ACK `spec.vpc` to the observed VPC only when attachment state is stable. Unresolved references and attaching/detaching states require review. An attached internet gateway alone establishes neither public exposure nor reachability. Live SDK and ACK compatibility remain unverified.


## NAT gateway discovery (experimental)

Opt in with `--kind nat_gateway`. Direct collection requires `ec2:DescribeNatGateways`, an account-scoped API without an owner-ID filter or returned owner field. The collector uses the existing STS account and SDK region checks before and after paginating. ACK requires namespaced list on `natgateways.ec2.services.k8s.aws`. The source retains only the gateway and reported VPC/subnet identities, lifecycle state, availability mode and connectivity type. Missing settings remain unknown; regional NAT gateways may omit a subnet. The ACK comparison uses explicit desired fields, leaves references unresolved and flags non-available direct state for review. IP addresses, tags, arbitrary messages and failure details are omitted. Gateway state and connectivity type do not establish routing, exposure or reachability. See [AWS DescribeNatGateways](https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_DescribeNatGateways.html) and [AWS NatGateway](https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_NatGateway.html). Live AWS and ACK compatibility remain unverified.


## Load balancer discovery (experimental)

Opt in with `--kind load_balancer`. Direct collection requires `elasticloadbalancing:DescribeLoadBalancers` (ELBv2), and ACK requires namespaced list on `loadbalancers.elbv2.services.k8s.aws`. The exact ARN must bind to the configured AWS account and region. Application, Network and Gateway Load Balancer types are supported. The source retains reported type, scheme, IP address type, VPC, subnet and security group IDs and state. ACK comparisons use explicit desired settings and reported VPC; subnet mappings, references or absent fields remain unresolved. DNS names, addresses, tags and state reasons are omitted. Listener, target group, WAF and route coverage are outside this increment. A reported scheme does not establish effective public exposure, and an active load balancer does not establish target health. See the [ELBv2 API](https://docs.aws.amazon.com/elasticloadbalancing/latest/APIReference/API_DescribeLoadBalancers.html). Live SDK and ACK compatibility remain unverified.


## RDS DB instance discovery (experimental)

Opt in with `--kind rds_instance`. Direct collection requires `rds:DescribeDBInstances`, and ACK requires namespaced list on `dbinstances.rds.services.k8s.aws`. Validate account and region using the instance ARN, and bind database identity to the immutable DB instance resource ID. The source retains the reported instance identifier, engine, VPC, security group IDs, availability category and explicit public-accessibility, encryption, Multi-AZ and deletion-protection flags. ACK comparisons use explicit desired fields and reported VPC; pending or incomplete identities and unresolved security-group references are not treated as matches. Endpoint hostnames, credentials, connection strings, tags and arbitrary status details are omitted. Reported settings alone establish neither actual exposure nor control effectiveness. DB clusters, proxies, snapshots and engine-level telemetry are outside this increment. See [AWS DescribeDBInstances](https://docs.aws.amazon.com/AmazonRDS/latest/APIReference/API_DescribeDBInstances.html). Live SDK and ACK compatibility remain unverified.


## Lambda function discovery (experimental)

Opt in with `--kind lambda_function`. Direct collection requires `lambda:ListFunctions`, and ACK requires namespaced list on `functions.lambda.services.k8s.aws`. The function ARN must match the configured account and region and identify the unpublished function; published versions and aliases are excluded. The source retains reported runtime, package type, architecture, execution role ARN, and VPC, subnet and security group identifiers. ACK comparisons use explicit desired settings and leave references unresolved. The AWS list response does not establish deployment health or execution status. Environment variables, code locations, descriptions, layer references, tags and credentials are not retained. No function invocation, role assumption, code download or policy evaluation occurs. See [AWS ListFunctions](https://docs.aws.amazon.com/lambda/latest/api/API_ListFunctions.html). Live SDK and ACK compatibility remain unverified.


## IAM role discovery (experimental)

Opt in with `--kind iam_role` and set the stable WARDLATTICE_FINGERPRINT_KEY (at least 32 bytes). IAM is account-global; use one collector per account for this kind and the profile namespace `aws.ACCOUNT.global`, independent of the configured STS region. Direct reads require `iam:ListRoles`, `iam:ListAttachedRolePolicies` and `iam:ListRolePolicies`; ACK requires namespaced list on `roles.iam.services.k8s.aws`. Verify the account via STS and each role ARN, using the immutable role ID as the graph identity. Inventory attached managed-policy ARNs, inline policy names, permissions boundary and maximum session duration. Persist only a keyed trust-policy fingerprint; never store raw policy documents or credentials. A denied or incomplete policy listing invalidates the snapshot rather than erasing its baseline. ACK comparisons use explicitly declared policy IDs and inline names; references and unspecified values remain unknown. No policy documents are fetched for permission evaluation, and no role is assumed. Policy membership does not establish effective permissions, which depend on policy contents, boundaries, session policies and other controls. Live IAM and ACK compatibility remain unverified.


## AWS asset relationships (experimental)

The example discovery profile enables `depends_on` relationships for co-observed VPC, subnet and security group associations, and `authenticates_as` for Lambda execution roles matched to a unique account-global IAM role ARN. Relationships are sourced from the direct resource observation, validated against the existing relationship-kind and target-slice allowlists, and bounded by the discovery contract limits. Collect both endpoint kinds in a single cycle to emit an edge. Older profiles without relationship permissions continue to receive asset observations only. A missing or unavailable endpoint, unresolved role ARN, ambiguous role match or transitional internet gateway is omitted rather than synthesized. Check source coverage and ledger evidence to distinguish incomplete collection from absence. These configuration relationships establish neither connectivity, effective authorization, nor an attack path.
