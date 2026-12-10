# Changelog

All notable changes to pogi are written down here.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and pogi uses
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.4.5] - 2026-12-10

### Added

- **CloudWatch: log alarms.** `PutLogAlarm` stores an alarm on a log group, and `DescribeAlarms` lists it.
- **Systems Manager: Automation runbooks run their steps.** `aws:executeAwsApi`, `aws:assertAwsResourceProperty`,
  `aws:waitForAwsResourceProperty`, `aws:approve`, `aws:branch`, `aws:pause` and `aws:sleep` steps run, with
  `onFailure` and step timeouts.
- **Cognito: passkeys.** `StartWebAuthnRegistration` and `CompleteWebAuthnRegistration` register a passkey, and
  `USER_AUTH` sign-in accepts a password or a passkey.

### Changed

- **Cognito sign-in behaves more like Cognito.**
  - Refresh tokens can rotate, and a reused one is refused. `RevokeToken` refuses an ID or access token and another client's token.
  - Challenge sessions refuse a replay, a wrong user name and a deleted user. Software token MFA follows AWS's rules, `SELECT_MFA_TYPE` included.
  - Pricing tiers limit the features a pool can turn on. A pool that turns on threat protection without naming a tier gets `PLUS`, as on AWS.
  - Pre-token generation triggers follow AWS's rules for V1 and V2 claims.
  - A user who signs up gets `email_verified` or `phone_number_verified` set to `false`. A pool that ignores letter case stores user names in lower case.
- **EventBridge behaves more like EventBridge.**
  - Event patterns follow AWS's rules for dotted keys, nested arrays, `exists` and exact numbers, and a bad pattern gets AWS's error. `TestEventPattern` checks the event's envelope.
  - Targets and buses are checked as AWS checks them: dead-letter queues, role ARNs, FIFO queues, KMS keys, input paths and templates, and the `PutEvents` limits. A target that is an event bus needs a role.
  - An archive keeps its managed rule, `DeleteEventBus` refuses a bus that still has rules, and a replay refuses a service's rule.
  - `CreateConnection` takes exactly one kind of authorization.
- **Step Functions sends status events.** A Standard execution puts an "Execution Status Change" event on the default bus when it starts, ends or is redriven. An `events:putEvents` task adds the execution to each event's resources, and fails with `EventBridge.FailedEntry` when an entry is refused.
- **S3 sends more events to EventBridge:** tag and ACL changes, and deletes in versioned buckets, with the reason and deletion type.
- **Systems Manager checks its input as AWS does.** Errors use AWS's messages, `GetOpsSummary` runs its aggregators, and a deleted OpsItem is gone about 10 seconds after `DeleteOpsItem`.

- **CloudWatch reads and alarms behave more like CloudWatch.**
  - `GetMetricData` checks its input with AWS's messages, pages with `NextToken`, and runs more metric math, `SEARCH` included.
  - Percentile and trimmed statistics (`p99`, `tm90`, `IQM` and the like) and high-resolution metrics are read back.
  - `GetMetricStatistics` groups datapoints by period and unit, and leaves out a period where no asked-for statistic exists.
  - Alarms look at the last complete periods, and their reason text names the datapoints, as on AWS.
  - `ListMetrics` pages, and dashboards, metric streams and insight rules are checked as AWS checks them.

## [0.4.4] - 2026-12-10

### Added

- **S3: `RenameObject`** on directory buckets, with S3's checks.
- **CloudWatch Logs: export tasks, Live Tail and KMS keys.**
  - `CreateExportTask` writes a log group's events to S3 as gzip files, and an export can be cancelled while it waits.
  - `StartLiveTail` streams new events as they arrive.
  - `AssociateKmsKey` and `DisassociateKmsKey` work with pogi's KMS keys.
  - `DescribeConfigurationTemplates` and `GetLogRecord` are added.

### Changed

- **S3 behaves more like S3.**
  - Bucket ACLs given at creation and log-delivery grants are kept, and each object version has its own ACL. New buckets still have ACLs off.
  - Lifecycle rules are checked as S3 checks them, including the S3 Express limits.
  - `GetObjectAttributes` returns an object's parts.
  - An SSE-KMS object's ETag is no longer the MD5 of its body, as on AWS.
  - Directory buckets refuse versioning, notification and replication settings.
- **CloudWatch Logs runs more of what it stores.**
  - Logs Insights reports query syntax errors with AWS's wording and position.
  - Grok patterns and the other transformers run on incoming events. A subscription can send the transformed event.
  - `PutLogEvents` publishes the `AWS/Logs` usage metrics and embedded metric format metrics to CloudWatch.
- **Lambda checks more, with AWS's wording.** Tags, aliases, event source mappings, function URLs and `AddPermission` principals are checked as AWS checks them.
  - `DeleteFunction` with the `$LATEST` qualifier is refused.
  - Deleting a version that an alias uses is refused with a conflict.
  - A new event source mapping starts in the `Creating` state.
- **API Gateway serves more like AWS.**
  - Custom gateway responses apply per stage, and templates can override the status and headers.
  - Gzip request bodies are read, and the default endpoint can be turned off.
  - `GetUsage` reports what each key used and has left, and `UpdateUsage` changes it.
  - Stage access logs reach their log group.
  - An edge-optimized domain name needs a certificate, as on AWS.
- **List calls refuse a page token pogi never issued.** Before, a made-up token quietly started over at page 1. Now it gets the service's own error, in many AWS, Google Cloud and Azure lists. A token past the end of a list, from a list that shrank between pages, gives an empty last page.
- **Elastic Load Balancing checks instance ids, and AppSync checks tag keys.** `RegisterTargets` refuses an instance id that is not `i-` followed by 8 or 17 hex digits. `CreateGraphqlApi` refuses tag keys that start with `aws:`.

## [0.4.3] - 2026-12-10

### Added

- **EC2: IPAM, route servers, transit gateway route tables, capacity reservations and VPN.** IPAM keeps IPAMs, scopes, pools, allocations, discoveries and resolvers. Transit gateway route tables keep associations, propagations and routes. Capacity reservations can be split and moved, and fleets and capacity blocks can be read. Customer gateways, VPN gateways and VPN connections keep state. All of them answer with EC2's errors. Nothing routes traffic, and `RunInstances` does not use up a capacity reservation.
- **IAM: SAML encryption and more of policy simulation.** SAML providers take private keys (up to 10) and an assertion encryption mode. `SimulateCustomPolicy` and `SimulatePrincipalPolicy` report the permissions boundary's decision, and `ListEntitiesForPolicy` takes a usage filter.

### Changed

- **S3 answers bad requests as S3 does.** Copy, range, checksum, multipart, ACL, Block Public Access, object lock and delete calls return S3's errors and headers.
  - New buckets keep S3's defaults, Block Public Access on and ACLs off, and now enforce them. A public bucket policy or a public ACL on a new bucket is refused with `AccessDenied`, as on AWS. Call `DeletePublicAccessBlock` first.
  - A write to a bucket with ACLs off may carry only an owner-only canned ACL: `private`, `bucket-owner-full-control` or `bucket-owner-read`.
- **DynamoDB answers as DynamoDB does.** Expression errors use DynamoDB's wording and quote the text near the bad token. `Query`, `Scan` and `GetItem` check their expressions in AWS's order, before the table lookup. `Select`, `Segment`, key conditions and `ExclusiveStartKey` are checked with AWS's text, for tables and indexes. Transactions and PartiQL return DynamoDB's errors, and PartiQL reports capacity per item read. A wrong JSON type is reported before any limit, and a string in a boolean field or a decimal in an integer field is read the way DynamoDB reads it.
- **IAM checks more, with AWS's wording.** Policy syntax errors and trust policy principals are checked as AWS checks them. Policies under `aws-service-role/` can't be attached. `ListPolicies` no longer returns tags or descriptions, and inline policy names match whatever their case.

## [0.4.2] - 2026-12-10

### Added

- **EventBridge Scheduler: retries and dead letters.** A delivery that fails is tried again under the schedule's retry policy, then sent to its dead-letter queue with the attributes AWS adds. `GetSchedule` returns AWS's default time zone and retry policy when you set none.

### Changed

- **EventBridge Scheduler checks input as AWS does.** Errors carry AWS's codes and wording for expressions, flexible time windows, start and end dates, target ARNs, retry and dead-letter settings, and tags.
  - The execution role must exist in pogi's IAM and trust `scheduler.amazonaws.com`. Make the role first.
  - Creating or deleting a schedule group needs a client token. The AWS SDKs and the CLI add one for you.

### Fixed

- **A lone `L` in a cron expression's day-of-week field** is accepted by EventBridge rules and Scheduler, and means every Saturday, as in AWS.

## [0.4.1] - 2026-12-09

### Fixed

- Containers on a native Linux engine now reach pogi through the pogi network, so they keep their own ports.

## [0.4.0] - 2026-12-09

Most of this release is AWS depth. Many AWS services now check input and answer as AWS does: the same error codes, messages, defaults and states. That is good for tests, and it also means code that only worked because pogi was loose can now fail. Read **Changed** first.

### Added

**Compute and containers**

- **ECS, task sets and more.** Task sets for services on the CodeDeploy controller, task protection, container instance attributes, managed daemons, service revisions and the deployment stop and continue calls. Errors carry ECS's codes and words. Express Gateway services are refused with `UnsupportedFeatureException`.
- **EKS.** Certificate authority rotation, registered (connected) clusters, capabilities, insights, EKS Anywhere subscriptions, add-on lifecycle and configuration checks from AWS's add-on catalog, and update history. Clusters are still k3s containers, so `kubectl` works.
- **Kubernetes clusters can call pogi on native Linux.** EKS, GKE and AKS clusters now reach pogi's token check through a relay on the pogi network's gateway address. The relay refuses connections from outside that network.
- **Batch.** Service environments, quota shares, service jobs, consumable resources, bulk cancel, job queue snapshots and fair-share and quota-share scheduling policies.
- **Auto Scaling.** Instance refresh, traffic sources, `LaunchInstances`, standby, predictive scaling with a flat forecast, batch scheduled actions and AWS's validation and paging.
- **Application Auto Scaling.** Scalable targets for every namespace with AWS's resource id and capacity rules, step, target-tracking and predictive policies (target tracking on DynamoDB makes its four alarms), scheduled actions with time zones, and scaling activities that stay after a target is deregistered.
- **EC2.** Network interfaces, EBS snapshots and volumes made from them, snapshot locks, `RegisterImage` and AMI settings (launch permission, deprecation, deregistration protection), security group rule ids, VPC peering inside one account, and `DescribeVpcEndpointServices` from a fixed catalog.
- **Lambda.** Response streaming with `InvokeWithResponseStream`, resource policies, code signing configs, capacity providers, per-qualifier event invoke configs and layer policies.
- **ECR.** The registry-level API (signing, pull-through cache rules, replication, scanning, registry policy and repository templates), image referrers, lifecycle previews and layer-upload errors worded as ECR words them.
- **Elastic Beanstalk.** Applications, versions processed from an S3 bundle, configuration templates checked against an option catalog, the platform catalog, environments that go from Launching to Ready, managed actions and CNAME swaps. Nothing runs behind an environment.
- **Elastic Load Balancing v2.** Trust stores with CA bundles and revocation lists, `GetResourcePolicy`, and many more checks on attributes, listeners, rules and target groups.

**Storage and data**

- **S3.** Directory buckets with `CreateSession`, bucket metadata configuration, object annotations, ABAC, bucket policy status, and configurations kept by id (analytics, inventory, metrics, intelligent-tiering). S3 now checks lifecycle, notification, website, replication, policy, CORS and tag documents the way S3 does.
- **S3 Tables.** The Iceberg REST catalog, maintenance configurations, replication (a table is copied to the destination bucket), policies, tags and CloudFormation and Cloud Control types.
- **DynamoDB.** Resource policies, Kinesis streaming destinations, export to S3 and import from S3, and Contributor Insights settings.
- **RDS.** Option groups, DB security groups, event subscriptions, IAM roles on instances and clusters, custom cluster endpoints, global clusters, failover, start, stop, read replicas, the RDS Proxy control plane, snapshot exports to S3 and snapshot copies. A read replica is a separate empty server, not a follower.
- **ElastiCache.** Replication groups with replica counts and shards, serverless caches, snapshots, parameter groups with engine defaults, reserved nodes, service updates, global datastores (primary only) and AWS's checks.
- **Redshift.** The cluster view with AWS's fields, the catalogs, usage limits, scheduled actions, event subscriptions, endpoint access, partners, resource policies and snapshot copy and access settings. Settings are stored; nothing is copied or run on a schedule.
- **Athena and Glue.** Athena gets capacity reservations, batch prepared statements, engine versions and typed DDL failures. Glue gets data quality rulesets, job updates and batch gets, and answers the rest of its API from its model.
- **OpenSearch.** Applications, capabilities, VPC endpoints, reserved instance offerings and migrations, and create checks for volumes, IOPS and zones. Every other operation in the model answers with stored state.
- **AWS Backup.** Vaults (including air-gapped ones), vault locks, plans, backup, copy and restore jobs that finish as records, legal holds, audit frameworks, report plans, restore testing and tiering. No data is copied.
- **Transfer Family.** Servers that pass through STARTING, connectors, AS2 agreements and profiles, workflows, host keys and web apps. A real SFTP server on S3 still runs.
- **Service Quotas.** AWS's recorded default quotas for many services come with pogi, with increase requests and history, tags, Automatic Management and utilization reports.

**Messaging and streaming**

- **SQS.** Receipt handles that name their queue and message, message move tasks that run in the background and can be cancelled, FIFO retry and retention rules, encryption modes, `RedriveAllowPolicy`, queue policy limits and batch rules, all worded as SQS words them.
- **SNS.** The SMS sandbox with opt-in numbers and origination lists, AWS's checks for topic attributes, permissions, redrive and tags, archive and replay policy checks, and FIFO sequence numbers.
- **Kinesis and Firehose.** `SplitShard`, `MergeShards`, `UpdateShardCount`, record size and distribution settings, channels (configuration only) and AWS's validation. Firehose checks create, update and put calls and fills in AWS's defaults.
- **MSK.** Clusters on Redpanda go CREATING, then ACTIVE. Replicators, cluster policies, SCRAM secret association, client VPC connections, cluster operations and AWS's Kafka version tables.
- **EventBridge.** Partner event sources, global endpoints, replay states, `UpdateEventBus` and `PutEvents` refusals as AWS words them.
- **Step Functions.** Distributed Map as a Map Run (`DescribeMapRun`, `ListMapRuns`, `UpdateMapRun`), `RedriveExecution`, and `TestState` with mocks.
- **SES.** Receipt rule sets, rules and IP filters, custom verification templates, `TestRenderTemplate`, tracking options, `SendBounce` and the v1 and v2 identity calls.

**Security and identity**

- **IAM.** Virtual MFA devices, service-specific credentials, signing certificates, account properties, policy simulation that names the matching statements, and AWS's error words and ordering.
- **STS.** AWS's input checks, SAML assertion checks, MFA codes, token size fields and `GetWebIdentityToken`.
- **KMS.** Multi-Region keys (`ReplicateKey` and `UpdatePrimaryRegion`), grants (stored and listed, not enforced), imported key material, ECDH key agreement, ML-KEM, `DryRun`, key last usage and a key policy lockout check.
- **Secrets Manager.** Replication to other Regions as real replica secrets, a Lambda-run rotation with schedules, and AWS's checks and wording.
- **Cognito.** User pool settings, terms, branding and UI customization, risk configuration, import jobs, passkey registration, and identity pool developer identities and `UnlinkIdentity`.
- **WAFv2.** Rule and capacity checks (with the 5000 WCU limit), API keys, logging, associations and the managed rule group catalog. WAF does not filter requests.
- **CloudTrail.** Event and advanced selectors, Insights selectors, resource policies, channels and `PutAuditEvents`.
- **AWS Config.** Conformance packs, stored queries, remediation, proactive resource evaluations and aggregator checks. No resource is discovered.

**Developer tools**

- **CodeDeploy.** ECS blue/green deployments with traffic shifting and rollback, application revisions, on-premises instances and AWS's checks on deployment groups.
- **CodePipeline.** Rollback, action revisions, webhooks, the job worker API for custom actions, held stage transitions and AWS's catalogs.
- **CodeBuild.** Build batches, sandboxes, fleets, resource policies, source credentials and webhooks.
- **AppConfig.** Experiments, account settings, extension versions and parameters, rollout steps with bake time, and reusable poll tokens.
- **CloudFormation and Cloud Control.** Cloud Control now has request ClientToken retries, `CancelResourceRequest`, schema checks for common types, and reads resources made outside it for queues, parameters and log groups.
- **X-Ray.** Filter expressions, service and trace graphs, groups, sampling targets, resource policies and trace retrieval. There is no UDP daemon: send segments through the API or an OpenTelemetry collector.
- **CloudWatch RUM.** App monitors, metrics destinations, resource policies and `PutRumEvents`.

**AI**

- **Bedrock.** Guardrails that check words, denied topics and sensitive information, system inference profiles, async invokes as real jobs, agent flows and prompts, an agent runtime that keeps sessions and steps, and Automated Reasoning policies.
- **AgentCore.** Runtimes, gateways, memories, browsers, code interpreters, policies, evaluators, credential providers and configuration bundles. Nothing is executed: gateways, tool calls and `InvokeAgentRuntime` run no code.
- **SageMaker.** Model package groups with policies, lineage, `Search`, image lifecycle, apps, and pipelines whose Condition and Fail steps run.

**Management and the rest**

- **CloudFront.** Multi-tenant distributions, connection groups, key value stores, VPC origins, real-time log configs, trust stores and `CopyDistribution`. Distribution domain names carry pogi's port.
- **API Gateway.** `GetExport`, `GetSdk`, `TestInvokeMethod`, documentation parts, client certificates and import warnings.
- **AppSync.** Event APIs with channel namespaces, merged APIs with source API associations, an API cache setting and introspection.
- **CloudWatch and CloudWatch Logs.** Alarm mute rules, metric streams, composite alarms that follow their children, and a fuller Logs Insights engine (`stats`, `bin`, `lookup`, `unnest`, `parse`). Logs also gets delivery sources and destinations, transformers, scheduled queries, anomaly detectors and lookup tables.
- **SSM.** Maintenance windows, OpsItems, Automation runs, inventory, compliance items, association versions and executions.
- **IoT Core.** Certificate transfer, CA certificates, logging, packages, billing groups, role aliases, streams and audit and mitigation records.
- **`pogi pull --all`** now downloads the image of every service that uses a container.

### Changed

These can break code that worked on v0.3.0.

- **SES checks senders and recipients on API sends.** A new identity is Pending, and an account is in the sandbox until `PutAccountDetails` turns on production access. While in the sandbox, `SendEmail`, `SendRawEmail`, `SendTemplatedEmail`, `SendBulkTemplatedEmail` and v2 `SendEmail` need a verified sender and verified recipients (the mailbox simulator addresses are exempt), or they fail with `MessageRejected`. SMTP is not checked. Verify an email address by opening the link in its verification message in the outbox (`GET` or `POST /_aws/ses/verify?identity=`). A domain is verified when pogi's Route 53 holds the `_amazonses` TXT record or the three DKIM CNAME records; DKIM and MAIL FROM follow their own records the same way.
- **SQS refuses a second `PurgeQueue` on a queue within 60 seconds** with `PurgeQueueInProgress`, as AWS does.
- **A new Firehose stream is CREATING for 5 seconds and a deleted one DELETING for 3.** Putting a record while the stream is CREATING fails with "not active". CloudFormation waits for both, so a stack that makes a stream finishes when it is ACTIVE.
- **CodeDeploy allows one active deployment per deployment group,** on every platform. A second `CreateDeployment` gets `DeploymentLimitExceededException`. A Server deployment to a group that selects no instance fails with `NO_INSTANCES`.
- **Cloud Control holds a resource for 1.5 seconds while its request is IN_PROGRESS.** A second call about the same resource gets `ConcurrentOperationException`. CloudFormation's own calls do not wait. A `ClientToken` reused with a different request gets `ClientTokenConflictException`.
- **Service roles must exist, and most must trust the service.** Firehose, CodeDeploy (deployment groups), CodeBuild and SageMaker now refuse a role that is missing from pogi's IAM or whose trust policy does not name the service (`firehose.amazonaws.com`, `codedeploy.amazonaws.com`, `codebuild.amazonaws.com`, `sagemaker.amazonaws.com`). RDS does the same for `AddRoleToDBInstance` and `AddRoleToDBCluster` (`rds.amazonaws.com`) and for export tasks (`export.rds.amazonaws.com`), API Gateway for the account's CloudWatch Logs role (`apigateway.amazonaws.com`), and Redshift for scheduled actions (`scheduler.redshift.amazonaws.com`). CodePipeline refuses a role that does not exist, and an MSK replicator whose role is missing fails. KMS key policies and ECR repository and registry policies refuse a principal that names a missing role. Make the role first.
- **MSK gives only the bootstrap broker strings the cluster's settings allow,** as AWS does. A cluster made with the default settings (TLS between clients and brokers) has only `BootstrapBrokerStringTls`, and `BootstrapBrokerString` is empty. pogi's broker speaks plain text, so set `EncryptionInfo.EncryptionInTransit.ClientBroker` to `PLAINTEXT` or `TLS_PLAINTEXT` and connect with `BootstrapBrokerString`. While a cluster is CREATING, `GetBootstrapBrokers` is refused.
- **SNS email and email-JSON subscriptions start as PendingConfirmation,** like HTTP and HTTPS ones. Nothing is delivered until the subscription is confirmed.
- **S3 objects are encrypted by default.** New objects carry SSE-S3, or the bucket's default encryption, on put, get, head, copy and multipart, as on AWS. `GetBucketEncryption` always shows `BucketKeyEnabled`.
- **Bedrock refuses model ids it does not know,** and retired models answer 404. `Converse` needs a first user message. A model released after your pogi needs a pogi update.
- **STS refuses more, in every IAM mode.** `DurationSeconds` over one hour when a role is assumed with a role session (role chaining), an expired web identity token, and a role assumed by a federated user. `GetSessionToken` and `GetFederationToken` refuse calls made with session credentials. `AssumeRole` still reads the trust policy only in soft and strict IAM mode.
- **More input is checked in one shared place.** For many services, a string that does not match AWS's pattern, and a required member that is missing, are refused with AWS's wording, where AWS was seen to refuse them. A value pogi once accepted can now fail with `ValidationException` or the service's own code.
- **API Gateway enforces the usage plan's throttle and quota at the stage** (`429 Too Many Requests` or `Limit Exceeded`).
- **Kinesis provisioned streams enforce per-shard write and read limits** and answer `ProvisionedThroughputExceededException` over them. On-demand streams are not limited.
- **Lambda refuses settings AWS refuses:** ephemeral storage size, package-type parameters, policy size, payload and request size and batch window.
- **AWS Config delivery channels need an existing S3 bucket,** and CloudTrail trails now also check their bucket policy, SNS topic, KMS key and CloudWatch Logs group.
- **Elastic Beanstalk checks solution stack and platform names** against AWS's current catalog. A retired name, such as an older platform version, fails with `InvalidParameterValue`. Use a name from `ListAvailableSolutionStacks`.
- **Backup legal holds block deletion** of what they cover.
- **AWS answers carry UUID request ids** (S3: 16 hex digits), a `Content-Length` on every answer that is not a stream, and JSON errors with the message under the member AWS uses.
- **API Gateway regional domain names** are `d-<id>.execute-api.localhost`, not a name made from the Region.

### Fixed

- **CodeBuild no longer panics** when a build has no artifacts and reaches POST_BUILD.
- **A KMS key looked up by ARN from another service now uses the Region in the ARN.** The IAM key policy check was skipped for these calls.
- **A DuckDB image used by Athena and BigQuery is no longer deleted** by the start-up cleanup of the next pogi.
- **Docker images no longer pile up.** Images pulled from pogi's registry are removed when pogi stops (unless state is saved), and AMI images left by a pogi that was killed are removed at the next start.
- **A Lambda function built for another CPU says so.** The error names both architectures and how to fix it (see "A Lambda function fails with exec format error" in the troubleshooting page).

## [0.3.0] - 2026-12-07

### Added

- **IAM checks resource policies and who may assume a role.** With `--iam strict` (or an account set to strict), AWS's own rules decide:
  - `AssumeRole`, `AssumeRoleWithWebIdentity` and `AssumeRoleWithSAML` check the role's trust policy: its principals (an account, a user or role ARN, `*`, a federated provider) and its conditions, such as `sts:ExternalId` and the web identity token's `:sub` and `:aud`.
  - The resource policies of SQS queues, SNS topics, KMS keys, Lambda functions (`AddPermission`) and Secrets Manager secrets are checked like S3 bucket policies. A KMS key policy must allow the caller, as in AWS.
  - A call from another account needs both sides: the resource's policy names the caller or its account, and the caller's own policies allow it (an account's root needs no identity policy). A queue, topic, key, function, secret or bucket with no policy refuses other accounts.
  - Service control policies restrict a member account's root user, which is a 12-digit access key. The management account, the default `test` credentials and accounts outside an organization stay exempt.
  - `Policy` and `PolicyArns` of `AssumeRole`, and `Policy` of `GetFederationToken`, limit the session to what the role (or user) and the session policy both allow.
  - Soft mode records the same refusals as "would deny", and off allows everything, as before. A malformed queue, topic, key or secret policy is refused when you store it.
  - Go callers get `iam.Service.Explain`, which answers allow or deny and names the policy and statement that decided.
- **Google Cloud users and IAM conditions.** `identities.gcp.users` in `pogi.yaml` adds users such as `alice@example.com`; `pogi env --account P --as alice@example.com` gives `gcloud` a credential for her, and IAM checks `user:alice@example.com`. A role binding with a condition (`request.time`, `resource.name`, `resource.type`, `resource.service`, with `==`, `!=`, `<`, `>`, `<=`, `>=`, `&&`, `||`, `!`, `startsWith`, `endsWith` and `timestamp()`) counts while the condition holds. A condition pogi cannot run is refused when the policy is set, with `INVALID_ARGUMENT` that names the part. Bucket policies now keep their conditions.
- **Azure RBAC counts group membership.** A role assigned to a group applies to its members, nested groups too. Graph refuses a group that would hold itself. A wrong client secret is refused with `AADSTS7000215` in every IAM mode, as before.
- **Simulate functions for Google Cloud and Azure** (`Service.Simulate` in `internal/gcp/iam`, `rbac.Simulate`): allow or deny, with the binding or role assignment that decided.
- **An IAM API, `pogi iam` and MCP tools, on all three clouds.** `/_pogi/api/iam` gives the mode (`GET`, `PUT`), identities, what each holds (`access`), a simulation (`POST simulate`: allowed or denied, and the statement, binding or role assignment that decided), the allow and would-deny log of an account (`decisions`), and the least-privilege policy pogi generated from what an identity called (`policy`, and `policy/attach`). `pogi iam mode`, `ls`, `access`, `simulate`, `decisions` and `policy` call it. The MCP server gets `iam_mode`, `iam_simulate` and `iam_policy`, and `iam_decisions` takes an `account`. See the [REST API](docs/reference/rest-api.md#iam) and the [CLI](docs/reference/cli.md#pogi-iam-see-and-test-iam-on-every-cloud).
- **The IAM recorder is saved.** What each identity called, for AWS, Google Cloud and Azure, is kept with `--persist` and in snapshots, and a reset clears it. Before, a restart lost it, so the generated policy started from nothing.
- **Request log: `iamAccount`.** A request with an IAM decision names the project or subscription it was for. `account` is an AWS account for every cloud, so a Google call showed `000000000000`.
- **An account center, in the admin API and the CLI.** `GET /_pogi/api/accounts` lists AWS accounts, Google Cloud projects and Azure subscriptions, those that were made and those that were only used ("in use, not created"). `POST` makes one through the cloud's own service (Organizations `CreateAccount`, Resource Manager, a subscription alias), `PATCH` renames it, `DELETE` closes it and `POST …/reopen` reopens a project or subscription. `pogi accounts ls`, `create`, `set`, `rm` and `reopen` do the same. See the [REST API](docs/reference/rest-api.md#accounts) and the [CLI](docs/reference/cli.md#pogi-accounts-list-create-and-close-accounts).
- **An IAM mode for each account, project and subscription.** `PATCH /_pogi/api/accounts/{id}` with `iam` (`off`, `soft`, `strict` or `default`) gives one account its own mode, so dev can run with IAM off while staging is strict, on one pogi. The AWS, Google Cloud and Azure checks, S3 `DeleteObjects`, the MCP `iam_decisions` tool and the console's IAM header read the mode of the request's account. It is saved with `--persist` and in snapshots.
- **Closing an account works as the real cloud does.** An AWS account is suspended and its calls get `AccountProblem`; a Google Cloud project is `DELETE_REQUESTED` and its calls get `PERMISSION_DENIED` (Resource Manager still answers, and `Undelete` brings it back); an Azure subscription is `Disabled`, refuses writes with `ReadOnlyDisabledSubscription` and still reads, and `enable` brings it back. One check in the gateway does it for every service. The default account, project and subscription, and an organization's management account, cannot be closed.
- **Azure `Microsoft.Subscription`.** `PUT`, `GET`, `DELETE` and list of `/providers/Microsoft.Subscription/aliases/{alias}` make a subscription with a new GUID, and the `rename`, `cancel` and `enable` actions change it. A cancelled subscription shows state `Disabled`.
- **Credentials for an account or one of its identities.** `GET /_pogi/api/accounts/{id}/env?as=` and `pogi env --account ID [--as IDENTITY]` give the lines for `aws`, `gcloud`, `az` and Terraform: an AWS account's root, a user's access key or a role's temporary credentials (with the expiry); a Google Cloud project or a service account's key file; an Azure subscription or a service principal's new client secret.
- **`accounts:` in `pogi.yaml`**, and Google Cloud service accounts and Azure service principals under `identities:`. An id in the wrong format, an unknown mode and a duplicate are refused with the line. They come back after a reset.
- **An Accounts page in the console.** `/_pogi/accounts` lists AWS accounts, Google Cloud projects and Azure subscriptions in one table each, with their status, resources and IAM mode. From it you create, rename, close and reopen accounts, change an account's IAM mode, and switch the console to an account. A row opens a drawer with the account's identities, resources by service and credentials to copy for the AWS CLI, gcloud, the Azure CLI and Terraform. The IAM page's mode switch is now labelled "Default for all accounts". See [Accounts](docs/reference/console.md#accounts).
- **An IAM center in the console, for each cloud.** `/_pogi/iam` now has five tabs, each a link (`?tab=`) drawn on the server, and every tab follows the console's account scope. **Identities** lists the scoped account's identities and makes and deletes them: AWS users, groups, roles (the trust policy starts out trusting the account) and access keys; Google Cloud users, service accounts and keys; Azure users, groups (with members) and service principals (an app, its service principal and a client secret). A key or secret is shown once, never in a URL or in the request log. **Access** shows what an identity holds (AWS policies and the boundary, Google bindings with their conditions, Azure role assignments, those through a group included) and attaches and detaches it. **Simulate** answers allow or deny with the reason and what decided it, from a form whose address holds the question. **Decisions** is the allow and would-deny log of the account, newest first, in pages. **Record and generate** is the recorder page that was there before; on Azure it now shows only the calls made in the console's subscription, where it used to show every subscription's. A failed write shows the cloud's own error on the page, and a closed account refuses writes. The sidebar entry is now "IAM". See [Console](docs/reference/console.md#iam-center).
- **Google Cloud and Azure have a default region.** `--gcp-region` (default `us-central1`) and `--azure-location` (default `eastus`), with `POGI_GCP_REGION`, `POGI_AZURE_LOCATION` and `server.gcpRegion` and `server.azureLocation` in `pogi.yaml`. An unknown value stops start-up with the list of valid ones. `pogi env` and the connect page now set `CLOUDSDK_COMPUTE_REGION`, `CLOUDSDK_COMPUTE_ZONE` and `AZURE_DEFAULTS_LOCATION`, so `gcloud compute instances create` needs no `--zone` and `az group create` needs no `--location`. `pogi tf --cloud gcp` uses the region.
- **Azure tables have a Location column** for Service Bus and Event Hubs namespaces, Event Grid topics, domains and system topics, container registries, function apps, web apps, container apps, App Configuration stores, SignalR, the databases' servers and Resource Manager's Resources.
- **The console follows the account scope on every page.** Activity, search and the Map show one account, or every account when the scope says all. The cost estimate counts traffic by account and name, and the header total follows the scope.
- **Docs on accounts, projects and subscriptions.** A new section in "How pogi works", a how-to ([Use several accounts](docs/how-to/use-several-accounts.md)) and the `account:` field in the configuration reference. The IAM page now says that the check uses condition keys and that cross-account calls are not checked yet.
- **`?account=` on `/_pogi/api/requests` and `/_pogi/api/resources`** cuts the answer to one AWS account.

### Changed

- **`AssumeRole` refuses a `DurationSeconds` above the role's `MaxSessionDuration`** with `ValidationError`, as AWS does, in every IAM mode. Before, any duration was accepted.
- **An explicit Deny in an identity policy beats a resource policy that names the caller.** Before, an S3 bucket policy Allow naming a user overrode the user's own Deny.
- **The console's location filter starts at the default region** for Google Cloud and Azure, not at `*`. Each is a list now, like AWS's Region: every region, "All locations", and for Google Cloud `global` and the multi-regions. A `US` bucket shows under every `us-*` region, `EU` under `europe-*` and `ASIA` under `asia-*`. Compute's zone and region paths and Cloud SQL's Region column are read too. **Reset to defaults** goes back to the default region.

### Fixed

- **Key Vault answers paths that start with two slashes.** Newer azurerm providers join the vault URI, which ends in `/`, to `/secrets/…`, so they send `//secrets/name`. pogi answered 404 "does not implement", and `azurerm_key_vault_secret` failed. Azure accepts the path, and now pogi does too.
- **`PutAccountName` and Organizations show the same account name.** The Account Management API kept its own name; both now read one name.
- **Azure and Google Cloud requests are logged with their real location.** The Activity drawer showed `us-east-1` for every call. It now reads the place from the URL or the body (for Azure, the resource's location), and says `global` when there is none.

- **Console tables follow the account scope.** A row with no account used to show under every account. About fifty AWS tables (ECS, CloudWatch, EventBridge, load balancers, API Gateway, IoT and others) now carry an Account column, and the console hides rows that name none.
- **Console writes are logged in the account they went to.** Activity showed every console write under `000000000000`, whatever the scope said.
- **IAM checks a call to another account's SQS queue against that queue's ARN.** It built the ARN with the caller's account, so a policy for the queue's real ARN never matched.
- **A Cloud Storage bucket made without a project goes to the default project,** not to every project. A name another project owns now gets Google's "not available" 409 instead of "you already own it".
- **Azure names that are DNS names are held once across subscriptions.** A storage account, Key Vault, Event Hubs or Service Bus namespace or App Configuration store whose name another subscription holds now gets a 409 conflict, as on Azure, instead of sharing its data. Deleting one in a subscription that does not hold it no longer drops the holder's data, and `checkNameAvailability` now says "taken" for these types.
- **A Cosmos DB database made through one database account stays with it.** Before, every account listed and changed every other account's SQL databases and containers, and could take their names. Now another account gets "not found", or a conflict if it asks for the name. The data plane (the SDK and the key) still has one database namespace for all accounts.
- **IoT shadows belong to one account, and a rule runs only on messages from its own account.** Before, two accounts with a thing of the same name shared one shadow, and every account's rules ran on every message. The broker is still one for all accounts, and a message from an MQTT client counts as the default account's.
- **API Gateway API keys and usage plans belong to one account.** Before, every account listed and could change every other account's keys and plans.

### Security

- **Built with Go 1.27.4,** which fixes GO-2026-6859 in `net/http`. Two libraries are updated for known issues that pogi's code reaches: `klauspost/compress` 1.20.2 (GO-2026-6865, a panic on some zstd frames, used by BigQuery's Arrow answers) and `gorilla/websocket` at its fixed commit (GO-2026-6278, a weak random mask key, used by IoT's MQTT over WebSocket). `golang.org/x/net` 0.62.0 fixes CVE-2026-78661, a denial of service in its HTML parser; pogi's code doesn't call that part.
- **The container image is scanned for known CVEs.** Every preflight builds the image and fails on a fixable HIGH or CRITICAL CVE. Each release runs the scans again before it publishes anything. The published image is scanned right after each release and once a week, with the results in GitHub's Security tab.
- **CodeQL scans the Go code weekly and on each release,** not on every push and pull request.

## [0.2.0] - 2026-10-27

### Security

- **The MCP endpoint refuses other websites.** `/_pogi/mcp` now has the same cross-origin check as the admin API, so a page on another local port can no longer call its tools.
- **More secrets are hidden in Activity.** SSM SecureStrings, Key Vault values, Google Secret Manager payloads, Azure SQL passwords, Lambda environment variables, Cognito tokens, security-token and API-key headers and query values now show as `[redacted]`. Names stay visible.
- **`evil.xlocalhost` is no longer treated as localhost.** Only `localhost`, `*.localhost` and the `-localhost` form pogi uses count.
- **The console's Azure role script quotes every value.** The least-privilege script put recorded scopes, the object id and the role definition into `az` commands without shell quoting, so a `'`, `;` or `$(...)` in a recorded value could run as a command when the script was run.
- **Each release has SLSA provenance.** `pogi.intoto.jsonl` on the release page is a signed record of how and from what source the archives and packages were built; `slsa-verifier` checks it ([how to check a download](docs/how-to/install.md)). GitHub's build attestations are still there too.
- **The Docker image's base images are pinned by digest,** so a changed upstream image cannot slip into a build. CodeQL now scans the Go code on every push and pull request.
- **Built with Go 1.27.3.** Go 1.27.2, which built 0.1.0, still trusted certificates from eight eMudhra intermediate certificate authorities whose keys were stolen ([GO-2026-6809](https://pkg.go.dev/vuln/GO-2026-6809)). Go 1.27.3 rejects them, so pogi's outbound HTTPS connections do too.

### Fixed

- **Python's BigQuery client reads TIMESTAMP columns.** `list_rows`, `query().result()` and `to_dataframe()` without the Storage Read API failed with "is not an int": the client sends `formatOptions.useInt64Timestamp=True`, and pogi only read lowercase `true`. Google services now read true/false query values in any case, as Google does (also Cloud Storage `versions`, `includeTrailingDelimiter` and BigQuery `deleteContents`).
- **Azure `$filter` works on resource and group lists.** `az resource list -g <group>` (with `--resource-type`, `--tag`) and `az group list --tag` now return what they ask for; the resource list used to be empty. A filter pogi cannot read is refused with a 400 `InvalidFilter`, as Azure does, instead of being ignored.
- **Lambda runs your code with a relative `--data-dir`.** With a path such as `--data-dir ./data`, a function run on your machine (not in Docker) failed with "Runtime exited during init". The runtime starts inside a folder under the data dir, so the relative path to its bootstrap pointed nowhere. pogi now turns the data dir into a full path at start.
- **Google create forms work.** The field the URL needs (such as `parent`) is now first in the form, and a `locations/*` part is filled in (`projects/pogi/locations/us-central1`). GKE "Create cluster" no longer fails for a missing parent.
- **Empty pages only offer Create when there is a button.** Otherwise they say to use the CLI, SDK or Terraform.
- **Saving an Azure resource names it** ("Managed cluster aks1 saved") and opens the service page that lists it.
- **Generated form titles use sentence case** ("Create node pool"), like the hand-made ones.
- **S3 buckets show in every region.** A bucket made in another region no longer vanishes from the S3 page when the region switcher is on `us-east-1`. Real AWS lists every bucket in the account, and so does pogi now.
- **A paused live refresh says so.** While you type, or have a drawer, dialog or ticked row open, a service page waits to refresh and now shows "Updates paused while you work here".
- **gcloud's GKE and Artifact Registry commands reach pogi.** `pogi env` sets their endpoint overrides; before, `gcloud container …` went to Google and failed with 401.
- **GKE: `gcloud container clusters create` and `delete` wait for their operation**, with no `--async`, and `clusters list` works without `--location`.
- **Cloud Functions: `gcloud functions deploy` needs no `--build-service-account`**, and `--allow-unauthenticated` works.
- **CloudFormation: a stack with no parameters can be updated with `aws cloudformation deploy`.** `GetTemplateSummary` sends an empty `Parameters` list, as AWS does.
- **Event Grid honours `queueName`** on Storage queue destinations, names a topic in its real resource group, and pogi's certificate covers the topic's own HTTPS endpoint.
- **Cloud Tasks lists locations.**
- **A pogi never removes another running pogi's containers**, such as the shared ECR forwarder.
- **`pogi ls` and the console show a long-tail resource's name.**
- **The Run buttons of the SQL editor and Logs** keep the shortcut (⌘↵ or Ctrl↵) in their tooltip instead of a key chip.
- **Numbers too big for their field are refused, not wrapped.** A Service Bus `MaxDeliveryCount` of 4294967297 was stored as 1, and a non-number became the default. Google `maxResults` and page sizes above 2147483647, Firebase Auth's `maxResults`, Cloud Logging severities and the console's Firestore limit wrapped the same way. They now get the cloud's 400, or are ignored where a number is optional.
- **Extra arguments are an error, and flags work anywhere.** Commands used to ignore words they do not take, so `pogi start version` started the server, and a flag after an argument was dropped, so `pogi ls s3 --endpoint URL` quietly used the default endpoint. Now pogi names the argument it did not expect. Flags may come before or after the arguments (`pogi snapshot --endpoint URL ls` works too), and `-h` at the end of any command prints its help.
- **`pogi reset` refuses empty and unknown names.** `pogi reset ""`, as from an unset variable in a script, used to reset every service, and a misspelled name reported success while resetting nothing. Both now fail with a message. `pogi reset` with no name still resets everything.
- **Bad settings from flags and environment variables fail.** `--iam stict`, `--storage bogus` or `POGI_PORT=abc` used to start pogi anyway. They now get the same checks as `pogi.yaml`. An unknown name in `--services` fails too and suggests close names; if you set LocalStack's `SERVICES`, every name in it must be one pogi has.
- **Chaos rules are checked.** A status outside 400-599, a rate outside 0-1 or a negative latency is refused by `pogi chaos add`, the console, MCP and the admin API, and `pogi.yaml` checks latency too. `pogi chaos ls --status 500` and the like fail, since those flags only mean something to `add`.
- **Client commands give up on a pogi that does not answer.** They used to wait forever; now they stop after 2 minutes and say so.
- **A failed `pogi snapshot export` leaves no file.** The file used to be created before the download, so an unknown name left an empty file. Now it appears only once the whole snapshot has arrived.
- **The start banner's `pogi env` hint fits the port.** On a port other than the one `pogi env` uses by default, it now shows `pogi env --endpoint URL`.
- **Bad client flag values fail.** `pogi env --shell nushell` used to print `sh` syntax, and `pogi logs -n -5` was accepted. Both now stop with a message.
- **Removing things says so.** `pogi snapshot rm`, `pogi chaos rm` and `pogi chaos clear` print what they removed.
- **`NO_COLOR` and `TERM=dumb` are respected.** `pogi cost` prints no bold text and `pogi pull` no redrawn progress line when either is set.
- **`pogi clean -h` prints its `--data-dir` flag correctly.**
- **Every command's help says what it does.** `-h` and `pogi help <command>` now show a one-line summary, the usage, an example and the flags, spelled `--name` as in these docs. Help goes to standard output, so it can be piped to `grep` or `less`.
- **Ctrl-C on `pogi start` answers at once, and a second one quits.** pogi used to print nothing until every container had stopped, and ignored a second Ctrl-C. Now it prints `Stopping… (press Ctrl-C again to quit now)` right away, and a second Ctrl-C ends it without waiting. `pogi clean` removes any container left behind.
- **`pogi clean` no longer asks when no one can answer.** Without a terminal it used to print `Delete these? [y/N]`, read no answer, delete nothing and exit 0, so a forgotten `--yes` in CI went unnoticed. Now it stops and asks for `--yes` or `--dry-run`. When some deletes fail, it prints each reason, counts only what it deleted and exits 1.
- **`/dev/null` is not a terminal.** pogi took any character device for a terminal, so `pogi clean < /dev/null` would prompt and `pogi start < /dev/null` could try to open the terminal screen. pogi now asks the system whether it is a real terminal.
- **Plainer errors for a missing snapshot, a missing path and a pogi that is not running.** `pogi snapshot rm`, `load` and `export` with an unknown name used to show the server's file path or `404 page not found`; now they say `no snapshot named "x" (pogi snapshot ls lists them)`, and the admin API answers 404. `pogi cost`, `pogi pull` and the MCP tools say `/x was not found`, not `stat /x: no such file or directory`. A pogi that is not running is `cannot reach pogi at …`, not `pogi: pogi is not reachable at …`.
- **An unknown service name is an error, not an empty list.** `pogi ls nosuch` and `pogi logs --service nosuch` used to print nothing and exit 0, which looked the same as "no resources". Now they fail with `no enabled service "nosuch" (pogi services lists them)`. The admin API answers `GET /_pogi/api/resources?service=` and `GET /_pogi/api/requests?service=` with 404 for a service that is not running. The terminal screen's Logs tab asks only for the log services that run, so it works with CloudWatch Logs or Cloud Logging turned off.
- **`pogi tf diagram` opens no browser in CI.** When standard output is not a terminal, it prints the page's address, as `--no-open` does.
- **`pogi status` shows problems.** Saved state pogi can't read or write, and ports it could not open, used to show only in the console and the terminal screen. `pogi status` now lists each under its first line, in red in a terminal.
- **A busy port is said once, and everywhere.** With `--headless`, a busy SMTP, AMQP or Azure Storage port showed as a `level=WARN` log line and again in the banner. Now the banner says it once (`--debug` logs it too). It is also a pogi problem: the terminal screen counts it in its header and lists it on the Overview tab, the console shows a banner and the bell a note, and `/_pogi/api/info` lists it under `problems` with `"kind":"port"`. Before, a busy port showed nowhere in the terminal screen.
- **Usage errors exit with 2.** A bad flag, a bad flag value, an argument a command does not take or a missing one now exits with `2`, in every command. Other errors still exit with `1`. A bad flag's message names the command and points to its `-h`.
- **`pogi --version` and `pogi -v` print the version.** They used to be read as unknown server flags and failed.
- **The terminal screen showed calls more than once.** Each tab switch started one more background refresh, so the same call could appear several times and the counts went up. Now there is one refresh. Log lines with line breaks or terminal escape codes no longer break the screen.
- **Snapshots are checked before they load.** A snapshot from a newer pogi, an empty one (`{}`) or one that does not decode is refused with a plain message that names the service. A load is all or nothing: if one service fails, the state stays as it was. A service this pogi does not know is skipped with a warning.
- **Saved state survives a power cut.** The state writer now flushes the temp file to disk before the rename, and the folder after it.
- **EC2 `RunInstances` honors `ClientToken`.** The same token with the same parameters returns the first call's reservation (also when many calls arrive at once); the same token with other parameters returns `IdempotentParameterMismatch`. Tokens are saved with the instances.
- **A code zip with a `../` or absolute entry is refused at upload.** Lambda `CreateFunction` and `UpdateFunctionCode` answer `InvalidParameterValueException` naming the entry; Azure Functions and Google Cloud Functions use the same check when they unpack.
- **A model call stops when the client leaves.** Bedrock, SageMaker, Comprehend and Translate calls to your local model now end with the request, not after a fixed 5 minutes. The limit is `ai.timeout` in `pogi.yaml` (default `5m`).
- **Busy ports are said plainly.** A busy main port exits 1 with "port N is in use (another pogi?); use --port". A busy SMTP, AMQP or Azure Storage port now shows in the start banner, next to its name.
- **A registry that never answers is named as one.** A timed-out image download says "The registry can't be reached". Calls pogi makes to your function host, a blob copy source and the Spanner emulator now have a time limit.
- **A restarted container no longer waits on port 0.** Docker names a container's host ports a moment after a start
  or restart; pogi read them at once, so under load an MQ broker reboot could wait 5 minutes on a port it never had.
  pogi now waits until Docker has named every published port, and says so if it never does.
- **A Lambda function that does not start in time says why.** The error names the slow part: the runtime never asked
  for work, or an extension had not finished its init, with the time each part became ready. The limit is
  `lambda.initTimeout` in `pogi.yaml`: AWS's 10 seconds by default; raise it on a slow or busy machine.
- **Databases keep their data in a volume.** Each database container mounts a Docker volume named
  `<container>-data`. A container that was removed, or won't start, is made again on the same volume, so its data
  stays; "recreated empty" is said only when the volume is gone too. A new database and a snapshot restore start from
  an empty volume. Deleting a resource, `pogi reset` and exiting without saved state remove the volumes. `pogi clean`
  now lists the containers and volumes kept for a data folder's saved state by folder, with `pogi clean --data-dir
  <folder>` to delete them.
- **Malformed requests get plain errors.** A request body that isn't JSON, or has a field of the wrong type, is answered
  with a sentence such as "the request body is not valid JSON" or "field QueueUrl must be a string, not number", in each
  cloud's own error shape. Go's parser text, when shown, follows after " — ". A bad `plan.json` is refused the same way.
- **Odd names are checked.** Azure resource group names (1 to 90 characters) and Blob container names (3 to 63 lowercase
  letters, digits and single hyphens) are refused with Azure's error codes, and GCS bucket names over 63 characters
  (222 with dots) with GCS's `invalid` error. A Pub/Sub name with `%2F` is refused as an invalid name instead of
  answering 501.
- **Saved state is safer.** One data folder is used by one pogi: a second one exits with "another pogi (pid N) is using
  <folder>". A state file that won't load is kept as `<name>.corrupt-<time>` and never overwritten, and the console
  bell and `/_pogi/api/info` say so. pogi stops at start, with a plain message, when it can't use the data folder or
  read an old `state.json`, instead of running without saving. A failing save (disk full, no permission) is logged
  once, shown in the console banner, the bell and status, and clears itself when saving works again.
- **Huge or deeply nested input no longer hurts pogi.** A Terraform file that nests deeper than 200 levels is refused with
  "<file>:<line>: nested too deep (over 200 levels)" (it used to crash all of pogi), and a crash while reading one is a plain
  400. Every console form now stops at the upload limit instead of filling the disk, and a refused upload shows its real
  size. SQS, DynamoDB and the other JSON and query APIs answer `413` for a body that is too large, not "does not
  implement".
- **Containers and Docker.** Every Docker call (create, start, inspect, remove, exec) now ends after 2 minutes, so an
  engine that never answers no longer leaves a database "creating" for ever or holds up shutdown. A dead or
  silent engine gives "Docker isn't running" or "Docker stopped answering", not raw network text, and a
  download cut by a dying engine no longer blames the registry. pogi now watches the container of every database,
  cache and k3s cluster (RDS, ElastiCache, MemoryDB, Cloud SQL, GKE, EKS, AKS and the others that run one): one
  that stops on its own turns "failed", with a note such as "killed: out of memory (raise Docker's memory limit)"
  or "stopped: exit 1 — <last log line>", and a container that dies while starting fails at once, not after 5
  minutes. A container removed while pogi was stopped is recreated with the note "its container was removed
  while pogi was stopped, so it was recreated empty". The console's Status column for databases, caches and
  similar resources now shows the note next to the status, such as "available · no database: Docker isn't running".

### Added

- **ARM templates and Bicep files deploy for real.** `az deployment group create` and `az deployment sub create` now make the template's resources, through pogi's own services and in `dependsOn` order. Templates can use parameters, variables, `copy` loops, conditions, nested deployments (Bicep modules), outputs and the common template functions such as `resourceId`, `reference`, `listKeys` and `uniqueString`. Bicep works too, because `az` turns it into a template first. A deployment ends Succeeded, or Failed with the error of the resource that failed. `az deployment operation group list` shows each step, and `az deployment group validate` checks a template without making anything. Before, a deployment was only stored, and `az deployment group create` failed on its first call.
- **Azure Resource Graph answers queries.** `az graph query` runs KQL (the Kusto query language) over pogi's resources (the `Resources` table) and its subscriptions and resource groups (`ResourceContainers`), with Azure Monitor's KQL subset. Results come in pages with `$skipToken`, as objects or as a table, and a bad query gets a 400 that says what is wrong. Before, every query answered an empty object.
- **Azure Policy is evaluated.** A create or update through Resource Manager that a `deny` policy of its subscription or resource group matches is refused with `RequestDisallowedByPolicy` and the policy's name. `az policy state list` and `az policy state summarize` report each resource against each `deny` and `audit` policy in scope, so a test can check that a resource is non-compliant. Rules use `if`/`then`, `field`, `value`, `allOf`, `anyOf`, `not`, all the operators and parameters. A rule with an unknown operator, and an assignment with a missing or unknown parameter, are refused. Before, policies were stored and never applied.
- **Azure pages list what Create makes.** Key Vault has a Vaults tab, Cosmos DB an Accounts tab, and App Service an App Service plans tab, so a saved resource shows up on its page.
- **Azure create everywhere.** Azure service pages have a Create button that opens the resource editor with the page's type picked. The editor has a Name field and builds the ID from the scope, and its starting bodies work as they are for the common types. A save returns to the page you came from. Resource Manager has a "Create resource group" form, and a group's drawer lists its resources.
- **Account center.** The scope pill now has Google location and Azure resource group and location, each a pick-or-type list filled from what pogi holds. Tables, counts and creates follow them, the bar above a table says how many rows are hidden, and "Reset to defaults" clears them. A create form drawer shows the scope of its own cloud.
- **Quieter, clearer notifications.** A 404 from a read no longer counts as an error in the bell, the sidebar or Home. The bell's toggles are real buttons, titles use service names, and it links to all errors in Activity. Toasts queue, pause under the pointer, and several new errors become one summary.
- **Data actions in the console.** DynamoDB's Query tab adds, edits and deletes items. Pub/Sub has a Messages tab to pull and ack messages. Kinesis has a Records tab to put and read records.
- **Lambda actions in the console.** Delete a function (row menu or bulk), update its code from a `.zip`, edit its environment variables, and create an event source mapping. The Invoke box now really starts with `{"hello": "pogi"}`.
- **Step Functions: start and stop executions** from the Run tab.
- **SNS: create and delete subscriptions** in the console.
- **EventBridge: rules get targets.** "Put rule" has a Targets list, and deleting a rule removes its targets.
- **Kubernetes in the console.** EKS, GKE and AKS get a short "Create cluster" form (AKS gets a Create button at all). A ready cluster's drawer has "Connect with kubectl": a kubeconfig download, the command to fetch it the cloud's way, and a `kubectl get nodes` line.
- **Browser tests for the console.** `test/e2e` drives the S3 page in Chromium (Playwright) against a real pogi. Run it with `scripts/ci.sh e2e`; `gate` runs it too.
- **How-to guides for each kind of service.** Thirteen guides in `docs/how-to/` get a service working in a few minutes, with the commands for AWS, Google Cloud and Azure and the output they print: storage, queues and topics, key-value and document databases, secrets and keys, functions and HTTP APIs, events and workflows, Kubernetes clusters, containers and VMs, SQL databases and caches, sign-in, logs and metrics, CloudFormation, and any Thin service. Rows on the [coverage page](docs/reference/coverage.md) link to them.
- **The Azure CLI signs in to pogi.** `pogi env` sets `AZURE_CORE_INSTANCE_DISCOVERY=false`. After `az cloud register` and a service-principal `az login` ([how](docs/how-to/connect-your-tools.md#azure-cli)), ARM commands such as `az group`, `az aks`, `az keyvault`, `az network dns`, `az eventgrid` and `az postgres` or `az mysql flexible-server create` reach pogi.
- **`gcloud run deploy` works.** pogi serves Cloud Run's Knative v1 API on the regional host gcloud calls, and `pogi env` points gcloud's Cloud Run API at `run.localhost` so that host resolves.
- **The console fits every width from 768px to 1920px.** No page scrolls sideways, toolbar fields stretch and shrink with Run at the end of its row, tables hide the columns you can spare on narrow screens (the drawer still shows them), and the footer sits at the bottom edge. A polish pass lined up headers, cards, drawers and numbers across pages.
- **JSON from the list commands.** `pogi status`, `services`, `ls`, `snapshot ls` and `chaos ls` take `--json`, `pogi logs --json` prints one JSON object per call, and `pogi cost --json` is short for `--format json`.
- **Help for each command.** `pogi help <command>` shows that command's flags, the main help names `pogi tf diagram` and links the docs and the issue tracker, and `pogi version -h` works.
- **Long and short flag names.** `logs --follow` and `--lines` (for `-f` and `-n`), `start -q` (for `--quiet`) and `tf diagram --output` (for `-o`).
- **`-` in snapshots.** `pogi snapshot export NAME -` writes to standard output, and `pogi snapshot import - NAME` reads standard input.
- **A clearer terminal screen.** Every list in the TUI is now a table with column headers, and narrow windows drop the least important columns first.
  - The top line shows whether pogi is ready, whether state is saved, the IAM mode, the region, the chaos rules and any saved-state problems.
  - Overview (was Dashboard) adds errors, average time and the last call for each service in use, calls per second, and the top errors.
  - Requests shows the selected call's details under the list, filters by cloud, and sorts by time, slowest or errors first.
  - Resources lists the services that hold something, beside their tables. Logs has a level column, a filter and a warnings-and-errors switch.
  - A new Flows tab lists the steps where one service hands work to another, such as an SNS message delivered to SQS.
  - Loading or deleting a snapshot and resetting one service now ask first. Inside `pogi start`, the footer says that `q` stops pogi.
- **`GET /_pogi/api/spans`** returns the recent flow steps: deliveries, function runs, dead-letter moves and notifications.
- **Image downloads you can see.** The console shows an image download and a container start in the resource's row, tells the bell
  when a resource is ready or a download failed (mute it with "Your resources"), and serves the work as JSON at
  `/_pogi/tasks`. A download fails when no data arrives for 2 minutes, or after 30 minutes, and Docker's errors come
  as plain sentences. `pogi pull <folder | plan.json>` (also `--all` and `--list`) downloads the images a stack needs ahead of time.
- **Clearer feedback in the console.** Buttons show they are busy and cannot be double-clicked. Messages name
  the resource ("Bucket photos created"), and pages you reach by redirect show a success bar. Deleting asks in
  pogi's own dialog, and removing a single chaos rule now asks too. Resource tables refresh themselves while a
  row is creating or deleting, a row shows image download progress or the plain reason it failed, and a top-bar
  indicator lists background work. Writes made in the console now appear in Activity with a "console" label.
- **Service icons in the console.** Every service now has its cloud's own icon (AWS, Azure and Google Cloud; a
  service with none shows a plain glyph). They show in the sidebar, the collapsed sidebar, each service page's
  header, `⌘K` results and Map nodes. The Terraform diagram uses the same icons. The counts now say how many
  services pogi covers (counted as products, with the Deep, Core and Thin split), Flows has its own sidebar
  link, service names on the Services page wrap instead of being cut off, Deep, Core and Thin badges explain
  themselves, and a service filled from the console shows under "In use".
- **Terraform cost.** `pogi cost ./infra` works out what a Terraform folder or a `plan.json` would cost a month
  on the real cloud. pogi reads the files itself and never runs Terraform. Each row says how sure pogi is
  (known, assumed, usage or needs), and a plan shows the cost before, after and the change. It prices AWS and
  Azure from price lists built into pogi, with no network. Google Cloud prices are not included yet. There is
  also a usage file, a size what-if (`--size`, `pogi cost sizes`), and output as a table, JSON or Markdown.
  The console's Cost page has a Terraform tab with a size picker, and the `estimate_terraform_cost` and
  `list_sizes` MCP tools give agents the same numbers. See
  [Estimate Terraform cost](docs/how-to/estimate-terraform-cost.md).
- **A diagram of your Terraform.** The new Terraform page draws each resource as a box, the references between
  them, and what a plan creates, updates, replaces or deletes, with what depends on each change. You can group
  by module or by network (VPC, VNet or Google network, with their subnets as frames), pan, zoom and export it
  as SVG or PNG. pogi keeps the last stack in memory, so the Cost page's Terraform tab shows the same one. See
  [See what a plan changes](docs/how-to/see-what-a-plan-changes.md).
- **`pogi tf diagram [path]`** sends a Terraform folder or plan to the running pogi and opens the Terraform page.
  With `-o diagram.svg` it writes the SVG with no running pogi.
- **11 more AWS services.** X-Ray keeps the traces you send
  and finds them again, with sampling rules and targets. A DAX cluster's endpoint is pogi's own DynamoDB, so a
  plain DynamoDB client pointed at it works. Amplify, Polly, Shield, CodeCommit, Location, Keyspaces,
  FSx, Resource Groups and CodeStar Connections keep their resources, so Terraform and the SDKs can create,
  read, update and delete them, but nothing runs behind them. See [Coverage](docs/reference/coverage.md).
- **38 more AWS services on the generated engine:** AppFlow, MediaConvert, IVS, Security Lake, QuickSight,
  Managed Grafana, VPC Lattice, Direct Connect, WorkSpaces, WorkSpaces Secure Browser, AppStream 2.0, Directory
  Service, Signer, Elastic Disaster Recovery, Cloud WAN, Device Farm, License Manager, MediaLive, MediaPackage,
  GameLift, Kinesis Video Streams, DataZone, Data Exchange, Clean Rooms, Resilience Hub, Application Recovery
  Controller, Payment Cryptography, Private CA, Firewall Manager, User Notifications, Compute Optimizer, Cost
  Optimization Hub, EC2 Image Builder, Storage Gateway, End User Messaging, Serverless Application Repository
  (its applications deploy through pogi's CloudFormation), Oracle Database@AWS and Aurora DSQL. Terraform and the
  SDKs can create, read, update and delete their resources, but nothing runs behind them.
- **Google Cloud services that really run.** Spanner runs Google's own emulator in Docker behind pogi's port.
  Bigtable runs Google's own emulator inside pogi, with no Docker, and pogi adds the instance admin API that
  emulator lacks. Each Memorystore for Redis instance is a real Redis container, and its `host` and `port` work
  for a client. Workflows runs your workflow's YAML: `assign`, `call` (HTTP, `sys.*` and subworkflows), `switch`,
  `for`, `try` with `retry`, `return` and `raise`. A step pogi doesn't support fails the execution with an error
  that names it.
- **Azure services that really run.** App Service web apps run their container image, or zip-deployed Node or
  Python code, at `<app>.azurewebsites.localhost`. Azure Files serves shares, directories, files and ranges.
  Data Lake Storage Gen2 serves the `dfs` endpoint on Blob Storage, with real directories and renames. A Cosmos DB
  account of kind MongoDB runs on a real MongoDB, and `listConnectionStrings` returns a string that a Mongo
  driver connects with.
- **More Thin services for Google Cloud and Azure.** Two new engines, like the one behind AWS's long tail, build
  services from Google's API descriptions and Microsoft's API specs. On them run Google Cloud services such
  as Cloud DNS, Filestore, Cloud Build, Dataproc and AlloyDB, and Azure services such as DNS, Policy, Front Door,
  Application Gateway, Firewall, Data Factory and Databricks.
  Terraform and the SDKs can create, read, update and delete their resources, but nothing runs behind them.
  Azure still refuses a resource type that pogi doesn't list, with a clear error.
- **<!-- count:total -->355 services: 144 AWS (90 with real behavior, 54 Thin), 108 Google Cloud (25 with real behavior, 83 Thin) and 103 Azure (30 with real behavior, 73 Thin)<!-- /count -->,** each product counted once. See [Coverage](docs/reference/coverage.md).
- `pogi env` now points gcloud at every Google API that pogi serves, and sets `SPANNER_EMULATOR_HOST` and
  `BIGTABLE_EMULATOR_HOST`. Some Google APIs share their paths, so pogi tells them apart by a prefix, such as
  `/redis/`. `pogi env` and `pogi tf --cloud gcp` add it for you. See
  [Connect your tools](docs/how-to/connect-your-tools.md#google-cloud).
- **Cloud Billing accounts (Google Cloud).** pogi has one open billing account, `000000-000000-000000`
  ("My Billing Account"). `gcloud billing accounts list`, `gcloud billing projects link` and `unlink`,
  Terraform's `google_billing_account` data source and `google_project.billing_account` work against it.
  A new project has no billing account until you link one, as in Google Cloud.
- **BigQuery Storage Read API.** pandas' `to_dataframe` and the Go client's `EnableStorageReadClient` now read
  tables through it, over gRPC on pogi's port. A read session takes selected fields, a row restriction (this
  runs on DuckDB, so it needs Docker) and one or more streams, and answers with Arrow record batches.
- **DynamoDB PartiQL.** `ExecuteStatement`, `BatchExecuteStatement` and `ExecuteTransaction` run `SELECT`, `INSERT`,
  `UPDATE` and `DELETE`, with `?` parameters, nested paths, `NextToken` paging and `RETURNING`. A bad statement, a
  failed condition or a duplicate key gets DynamoDB's error.
- **Aurora DSQL clusters you can connect to.** With Docker, each cluster is a real PostgreSQL 16. Connect on pogi's
  own port over TLS, as `admin`, with a token from `aws dsql generate-db-connect-admin-auth-token` as the password.
- **Route 53 private zones answer DNS.** EC2 instances, ECS tasks, Lambda functions and Batch jobs that pogi runs in
  a VPC resolve names from the private hosted zones of that VPC. Other names go to the host's resolver, and the
  host's own DNS is not changed. `AssociateVPCWithHostedZone`, `DisassociateVPCFromHostedZone` and
  `ListHostedZonesByVPC` are new.
- **CodeDeploy ECS blue/green.** A deployment starts a replacement task set, moves the load balancer listener's
  traffic all at once, by canary or linearly, runs the lifecycle hooks, then ends the original tasks. A failed hook,
  an alarm or a stop with rollback puts traffic back. ECS services on the `CODE_DEPLOY` controller have task sets.
- **Service Quotas defaults.** `GetAWSDefaultServiceQuota`, `GetServiceQuota`, `ListServiceQuotas`,
  `ListAWSDefaultServiceQuotas` and `ListServices` answer from 73 default quotas for 13 services, each taken from an
  AWS documentation page.

### Removed

- **Amazon CodeGuru Reviewer.** AWS stopped taking new customers for it on November 7, 2025, and pogi lists only
  products that are open to new customers.
- **Azure Database for MariaDB.** Microsoft retired it in September 2025.

## [0.1.0] - 2026-10-17

The first release. pogi is one Go binary that emulates AWS, Google Cloud and Azure on one port
(7644), with a CLI, a terminal UI and a web console. It starts in about 25 ms and uses about 64 MB
at idle ([how we measured](docs/reference/benchmarks.md)).

### Added

- **181 services**: 131 AWS, 26 Google Cloud and 24 Azure.
  [docs/reference/coverage.md](docs/reference/coverage.md) lists each one, what it does and what
  it does not do.
  - AWS: S3, SQS, SNS, DynamoDB, Lambda, API Gateway, Step Functions, EventBridge, CloudFormation
    and the CDK, IAM, KMS, Secrets Manager, ECS, EKS, RDS and many more. 70 of them come from the
    botocore API models ([docs/reference/aws-long-tail.md](docs/reference/aws-long-tail.md)).
  - Google Cloud: Cloud Storage, Pub/Sub, Firestore, BigQuery, Cloud Run, Cloud Functions, Cloud
    SQL, Kubernetes Engine, Compute Engine and more.
  - Azure: Blob, Queue and Table Storage, Cosmos DB, Key Vault, Service Bus, Event Hubs, Functions,
    Azure SQL, Kubernetes Service, Virtual Machines and more. Azure Storage also listens on
    Azurite's ports, 10000-10002.
- **Works with the tools you already use**: the AWS, Google Cloud and Azure SDKs and CLIs,
  Terraform and the CDK. `pogi tf` prints a Terraform provider override and `pogi env` prints the
  SDK settings.
- **LocalStack compatibility**: the `/_localstack/health` and `/_localstack/init` endpoints, init
  hooks, the `Ready.` log line and the `SERVICES`, `PERSISTENCE`, `DEBUG`, `DEFAULT_REGION` and
  `GATEWAY_LISTEN` variables. `--port 4566` keeps the old endpoint. See
  [docs/how-to/migrate-from-localstack.md](docs/how-to/migrate-from-localstack.md).
- **Real engines in containers** when Docker or Podman is running: databases, caches, Kafka,
  OpenSearch, Kubernetes (EKS, GKE and AKS on k3s), container services and VMs. Without Docker those
  resources are kept as metadata only. pogi also runs inside a container with the Docker socket mounted.
- **State that survives restarts**: storage modes `memory`, `hybrid`, `persistent` and `wal`, set
  for all services or per service. `persistent` and `wal` keep every acknowledged write through a
  `kill -9`. Named snapshots can be saved, loaded, exported and imported.
- **`pogi.yaml`** for settings, identities, seed resources, CloudFormation stacks and chaos rules,
  applied at start and after every reset.
- **Testing tools**: IAM enforcement (`--iam soft|strict`), optional SigV4 signature checks, chaos
  rules (errors and latency per service, operation or rate), and `aws-cn` and `aws-us-gov`
  partitions.
- **Input checks**: requests are checked against each API's own limits (lengths, ranges, patterns
  and allowed values), and unknown operations or resource types fail with the cloud's own error.
- **Clean shutdown**: on Ctrl-C or SIGTERM pogi stops what it started and prints the list. With
  saved state, its containers are stopped and come back on the next start. `pogi clean` removes
  containers and volumes left behind by a pogi that is gone.
- **Crash safety**: a panic in one request or background task is logged and answered with a 500 in
  the cloud's own error shape. pogi keeps running.
- **Safe on localhost**: pogi refuses requests that web pages on other sites send to it (cross-site
  requests and DNS rebinding). Uploads are limited to 10 MB per file (`--max-upload-mb`), and an
  upload that stalls for 30 seconds is closed. A local CA gives TLS and `*.localhost` hostnames.
- **For coding agents**: an MCP server (`pogi mcp`, or `/_pogi/mcp` over HTTP) with 22 tools, and
  `pogi agents init` to add a pogi brief to `AGENTS.md`.
- **Commands**: `start`, `tui`, `status`, `services`, `wait`, `config`, `env`, `aws`, `tf`,
  `kubeconfig gke`, `logs`, `ls`, `reset`, `clean`, `snapshot`, `chaos`, `lambda-sdks`, `cert`,
  `doctor`, `mcp`, `agents init` and `version`.
- **Install** with Homebrew on macOS (`brew install nrndev/tap/pogi`), `.deb` and `.rpm` packages
  on Linux, Scoop on Windows, Docker (`ghcr.io/nrndev/pogi`), `go install`, or a release archive
  for Linux, macOS and Windows on amd64 and arm64. The checksums and the image are signed with
  cosign, and the archives and packages carry GitHub build attestations ([how to check a download](docs/how-to/install.md)).

[Unreleased]: https://github.com/nrndev/pogi/compare/v0.4.5...HEAD
[0.4.5]: https://github.com/nrndev/pogi/compare/v0.4.4...v0.4.5
[0.4.4]: https://github.com/nrndev/pogi/compare/v0.4.3...v0.4.4
[0.4.3]: https://github.com/nrndev/pogi/compare/v0.4.2...v0.4.3
[0.4.2]: https://github.com/nrndev/pogi/compare/v0.4.1...v0.4.2
[0.4.1]: https://github.com/nrndev/pogi/compare/v0.4.0...v0.4.1
[0.4.0]: https://github.com/nrndev/pogi/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/nrndev/pogi/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/nrndev/pogi/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/nrndev/pogi/releases/tag/v0.1.0
