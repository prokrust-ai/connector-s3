# Amazon S3 connector

The provider reads current membership from S3 and pins every selected object version. It verifies expected bucket owner and exact version, ETag and size on staging. CSV, gzip CSV, TSV, gzip TSV and Parquet stage as whole byte-identical files. Source identity includes the bucket owner, original locator and object version. The plan reports versioned membership because a paginated list is not an atomic bucket snapshot.

Install the `S3Connection` CRD once through the matching `prokrust-crds` chart. Install the controller chart in the Prokrust installation namespace with immutable image and descriptor digests. Supply `controllerApiServerEndpoints` for Kubernetes API access under system default-deny, namespaced workspace RoleBindings, the runtime ServiceAccount and egress for the source and artifact storage. Enable the generated descriptor through platform installation configuration. Drain connection roots before controller uninstall.

```yaml
apiVersion: aws.sources.prokrust.ai/v1beta1
kind: S3Connection
metadata:
  name: sample-source
spec:
  bucket: example-data
  region: us-east-1
  prefix: exports/
  bucketOwner: "123456789012"
  expectedPrincipalArn: arn:aws:iam::123456789012:role/source-reader
  credentialsSecretRef:
    name: sample-source-credentials
```

The workspace Secret has `access-key-id`, `secret-access-key` and optional `session-token` keys. Each mounted Secret generation is checked with STS against the immutable principal before use. Source credentials are separate from artifact credentials. Administrators control which workspace principals can select each credential binding. Limit source permissions to the admitted bucket/prefix. Probe and planning use `s3:ListBucketVersions`, browse uses `s3:ListBucket`, and staging uses `s3:GetObjectVersion`. [Amazon S3 authorization reference](https://docs.aws.amazon.com/service-authorization/latest/reference/list_amazons3.html)

The selector is `{schemaVersion: v1, config: {kind: prefix, path: exports/}}` or `{schemaVersion: v1, config: {kind: object, path: exports/file.csv}}`. Prefix selections include current versions under the path and skip directory markers. Planning rejects unsupported file formats and null object versions. Pin object versions through staging and keep them retained at the source. The v1 reader does not split an original file across partitions or enforce a native billed-byte cap.

Source-byte usage counts delivered object bytes and the provider's typed JSON projection of listing and identity responses. Source request usage counts SDK calls with automatic retries disabled. SDK transport read-ahead and cloud-side accounting can differ from these measured counters. [AWS SDK retry behavior](https://docs.aws.amazon.com/sdk-for-rust/latest/dg/retries.html)

## Build and check

Use Rustup with the toolchain in `rust-toolchain.toml`, Git, CMake, a C/C++
toolchain, Python 3.12 or later, Go 1.23 or later, and Helm 3.19. The tests use local fixtures.
Cargo fetches the [connector SDK](https://github.com/prokrust-ai/connector-sdk)
and protocol at the exact public revision in `Cargo.lock`.

```sh
sh scripts/check.sh
docker build --target runtime --build-arg PROKRUST_BUILD_VERSION=1.0.0-dev -t connector-s3:dev .
```

The check runs formatting, Clippy, locked tests and chart renders. The Docker
image runs the connector runtime by default. Pass `controller` for controller
mode. Running either mode requires the corresponding installation resources.

Use `sh scripts/check.sh admission` to exercise the rendered policies against
the Go tests from the locked SDK. Reference checks compare the rendered CRD,
descriptor and committed SDK catalog without recompiling the controller.
CI leaves Dockerfile and binary finalizer validation to the release build.

## Contribute

Edit `descriptor/` and keep the copies in
`charts/connector-s3/files/registry/` in sync. The chart under
`charts/prokrust-s3-crds/` contains the provider's CRD source.
Coordinate schema changes with the core CRD release before installation.
For SDK updates, change every SDK revision in `Cargo.toml` and update
`Cargo.lock`. From the matching SDK checkout, run
`python3 scripts/export-status-reference.py --provider /path/to/connector-s3`.
Review the generated condition catalog and rerun this repository's checks.

## Releases

To cut a release candidate, merge `main` into `pre-release` through a pull
request using a merge commit. For a stable release, merge `main` into
`release` the same way. [Promotion](.github/workflows/promote.yml) tags
the tested `main` commit. [Publication](.github/workflows/publish.yml) uses
one version for the GitHub release, runtime image, descriptor and both signed
Helm charts.

- Install the [controller](charts/connector-s3/README.md) from `oci://ar.prokrust.io/charts/connector-s3`.
- The shared `prokrust-crds` chart uses `oci://ar.prokrust.io/charts/prokrust-s3-crds`
  as an optional dependency. Set `features.connectors.s3=true` there.
  Keep a single owner for the CRD in each cluster.

Use a verified release for installation. Local builds are for development.

## License

[Apache License 2.0](LICENSE). See [NOTICE](NOTICE) for attribution.
