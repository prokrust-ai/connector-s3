use std::path::{Component, Path, PathBuf};

use async_trait::async_trait;
use aws_credential_types::Credentials;
use aws_sdk_s3::config::{Region, retry::RetryConfig};
use aws_sdk_s3::error::{ProvideErrorMetadata, SdkError};
use aws_sdk_s3::operation::list_object_versions::ListObjectVersionsOutput;
use bytes::Bytes;
use connectrpc::ErrorCode;
use percent_encoding::{AsciiSet, CONTROLS, utf8_percent_encode};
use prokrust_connector_sdk::aws_identity::AwsRoleArn;
use prokrust_connector_sdk::protocol::sha256_hex;
use prokrust_connector_sdk::wire::*;
use prokrust_connector_sdk::{
    AttemptContext, Failure, OriginalInput, OutputWriter, PartitionWriter, PartitionedSource,
    PlanDefinition, Result, SelectorSchemas, SourceDiscovery, make_selector, now,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::sync::Mutex;

pub const CAPABILITIES: &[&str] = &[
    "probe",
    "browse",
    "inspect",
    "original-files",
    "versioned-membership",
    "source-byte-budget",
    "staged-byte-budget",
    "source-request-budget",
];
pub const SELECTOR_SCHEMA: &str = include_str!("../descriptor/selector-v1.json");
pub const CONNECTION_SCHEMA: &str = include_str!("../descriptor/connection-v1.json");
const CREDENTIALS: &str = "/etc/prokrust/connector/source";
const PATH_ESCAPE: &AsciiSet = &CONTROLS
    .add(b' ')
    .add(b'%')
    .add(b'?')
    .add(b'#')
    .add(b'\\')
    .add(b'[')
    .add(b']')
    .add(b'"')
    .add(b'<')
    .add(b'>')
    .add(b'`')
    .add(b'{')
    .add(b'}');

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Config {
    bucket: String,
    region: String,
    prefix: String,
    bucket_owner: String,
    expected_principal_arn: String,
    credentials_secret_ref: SecretReference,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SecretReference {
    name: String,
}

#[derive(Serialize, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "camelCase")]
enum SelectionKind {
    Prefix,
    Object,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Selection {
    kind: SelectionKind,
    path: String,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Object {
    key: String,
    version: String,
    etag: String,
    size: u64,
}

enum Principal {
    Role(AwsRoleArn),
    User(String),
}

pub struct S3 {
    config: Config,
    principal: Principal,
    client: Mutex<Option<(PathBuf, aws_sdk_s3::Client)>>,
}

impl S3 {
    pub fn new(config: Config) -> Result<Self> {
        let validator = jsonschema_for_config(&config)?;
        if !validator
            || !key_in_scope(&config.prefix, &config.prefix, true)
            || (!config.prefix.is_empty() && !config.prefix.ends_with('/'))
        {
            return Err(invalid_config());
        }
        let principal = match AwsRoleArn::parse(&config.expected_principal_arn) {
            Ok(role) => {
                role.endpoint_suffix(&config.region)
                    .map_err(|_| invalid_config())?;
                Principal::Role(role)
            }
            Err(_) => {
                let pieces = config
                    .expected_principal_arn
                    .splitn(6, ':')
                    .collect::<Vec<_>>();
                if pieces.len() != 6
                    || pieces[0] != "arn"
                    || !matches!(pieces[1], "aws" | "aws-cn" | "aws-us-gov")
                    || pieces[2] != "iam"
                    || !pieces[3].is_empty()
                    || pieces[4].len() != 12
                    || !pieces[4].bytes().all(|byte| byte.is_ascii_digit())
                    || !pieces[5].starts_with("user/")
                    || pieces[5].ends_with('/')
                {
                    return Err(invalid_config());
                }
                Principal::User(config.expected_principal_arn.clone())
            }
        };
        Ok(Self {
            config,
            principal,
            client: Mutex::new(None),
        })
    }

    pub fn schemas() -> Result<SelectorSchemas> {
        SelectorSchemas::new([("v1", SELECTOR_SCHEMA)])
    }

    async fn client(&self, context: &AttemptContext) -> Result<aws_sdk_s3::Client> {
        let root = Path::new(CREDENTIALS);
        let directory = tokio::fs::read_link(root.join("..data"))
            .await
            .map_err(|_| invalid_credentials())?;
        if !matches!(directory.components().next(), Some(Component::Normal(_)))
            || directory.components().count() != 1
        {
            return Err(invalid_credentials());
        }
        let mut cached = self.client.lock().await;
        if let Some((generation, client)) = &*cached
            && generation == &directory
        {
            return Ok(client.clone());
        }
        let path = root.join(&directory);
        let access = credential(&path, "access-key-id", false)
            .await?
            .ok_or_else(invalid_credentials)?;
        let secret = credential(&path, "secret-access-key", false)
            .await?
            .ok_or_else(invalid_credentials)?;
        let session = credential(&path, "session-token", true).await?;
        let credentials =
            Credentials::new(access, secret, session, None, "prokrust-s3-source-secret");
        let region = Region::new(self.config.region.clone());
        let retry = RetryConfig::standard().with_max_attempts(1);
        let sts = aws_sdk_sts::Client::from_conf(
            aws_sdk_sts::Config::builder()
                .behavior_version_latest()
                .region(region.clone())
                .credentials_provider(credentials.clone())
                .retry_config(retry.clone())
                .build(),
        );
        context.source_request()?;
        let identity = sts
            .get_caller_identity()
            .send()
            .await
            .map_err(source_error)?;
        let account = identity.account().ok_or_else(invalid_credentials)?;
        let arn = identity.arn().ok_or_else(invalid_credentials)?;
        let user_id = identity.user_id().ok_or_else(invalid_credentials)?;
        charge_metadata(context, &(account, arn, user_id))?;
        let matches = match &self.principal {
            Principal::Role(role) => role.matches_caller(account, arn, user_id),
            Principal::User(expected) => expected == arn,
        };
        if !matches {
            return Err(Failure::new(
                ErrorCode::PermissionDenied,
                "SOURCE_IDENTITY_MISMATCH",
                "mounted credentials do not match the admitted AWS principal",
            ));
        }
        let client = aws_sdk_s3::Client::from_conf(
            aws_sdk_s3::Config::builder()
                .behavior_version_latest()
                .region(region)
                .credentials_provider(credentials)
                .retry_config(retry)
                .build(),
        );
        *cached = Some((directory, client.clone()));
        Ok(client)
    }

    fn selection(&self, selector: &Selector) -> Result<Selection> {
        let selected: Selection =
            serde_json::from_slice(&selector.canonical_json).map_err(|_| invalid_selection())?;
        if !key_in_scope(
            &self.config.prefix,
            &selected.path,
            selected.kind == SelectionKind::Prefix,
        ) {
            return Err(invalid_selection());
        }
        Ok(selected)
    }

    fn source_identity(&self, path: &str) -> String {
        let locator = locator(&self.config.bucket, path);
        let suffix = sha256_hex(
            format!(
                "{}\0{}",
                self.config.bucket_owner, self.config.expected_principal_arn
            )
            .as_bytes(),
        );
        format!("{locator}#source={suffix}")
    }

    async fn versions(
        &self,
        client: &aws_sdk_s3::Client,
        path: &str,
        markers: &(Option<String>, Option<String>),
        max: i32,
        context: &AttemptContext,
    ) -> Result<ListObjectVersionsOutput> {
        context.source_request()?;
        let response = client
            .list_object_versions()
            .bucket(&self.config.bucket)
            .prefix(path)
            .expected_bucket_owner(&self.config.bucket_owner)
            .max_keys(max)
            .set_key_marker(markers.0.clone())
            .set_version_id_marker(markers.1.clone())
            .send()
            .await
            .map_err(source_error)?;
        let versions = response
            .versions()
            .iter()
            .map(|entry| {
                (
                    entry.key(),
                    entry.version_id(),
                    entry.is_latest(),
                    entry.size(),
                    entry.e_tag(),
                )
            })
            .collect::<Vec<_>>();
        let deleted = response
            .delete_markers()
            .iter()
            .map(|entry| (entry.key(), entry.version_id(), entry.is_latest()))
            .collect::<Vec<_>>();
        charge_metadata(
            context,
            &(
                versions,
                deleted,
                response.is_truncated(),
                response.next_key_marker(),
                response.next_version_id_marker(),
            ),
        )?;
        Ok(response)
    }
}

#[async_trait]
impl SourceDiscovery for S3 {
    async fn probe(&self, context: &AttemptContext) -> Result<ProbeConnectionResponse> {
        let client = self.client(context).await?;
        let response = self
            .versions(&client, &self.config.prefix, &(None, None), 1, context)
            .await?;
        let usable = response
            .versions()
            .iter()
            .all(|entry| entry.is_latest() != Some(true) || versioned(entry.version_id()));
        Ok(ProbeConnectionResponse {
            usable,
            diagnostics: if usable {
                vec![]
            } else {
                vec![Diagnostic {
                    code: "SOURCE_VERSION_REQUIRED".into(),
                    field_path: "prefix".into(),
                    message: "source contains an object without an immutable version ID".into(),
                    ..Default::default()
                }]
            },
            ..Default::default()
        })
    }

    async fn browse(
        &self,
        parent: Option<&Selector>,
        page_size: u32,
        cursor: Bytes,
        context: &AttemptContext,
    ) -> Result<BrowseSourcesResponse> {
        let selection = parent.map(|parent| self.selection(parent)).transpose()?;
        if selection
            .as_ref()
            .is_some_and(|value| value.kind == SelectionKind::Object)
        {
            return Ok(BrowseSourcesResponse::default());
        }
        let prefix = selection
            .as_ref()
            .map_or(self.config.prefix.as_str(), |selection| {
                selection.path.as_str()
            });
        let continuation = (!cursor.is_empty())
            .then(|| String::from_utf8(cursor.to_vec()).map_err(|_| invalid_selection()))
            .transpose()?;
        let client = self.client(context).await?;
        context.source_request()?;
        let result = client
            .list_objects_v2()
            .bucket(&self.config.bucket)
            .prefix(prefix)
            .delimiter("/")
            .max_keys(page_size as i32)
            .set_continuation_token(continuation)
            .expected_bucket_owner(&self.config.bucket_owner)
            .send()
            .await
            .map_err(source_error)?;
        let folders = result
            .common_prefixes()
            .iter()
            .filter_map(|entry| entry.prefix())
            .collect::<Vec<_>>();
        let objects = result
            .contents()
            .iter()
            .map(|entry| (entry.key(), entry.size(), entry.e_tag()))
            .collect::<Vec<_>>();
        charge_metadata(
            context,
            &(
                &folders,
                &objects,
                result.is_truncated(),
                result.next_continuation_token(),
            ),
        )?;
        let mut entries = Vec::new();
        for (path, kind) in folders.into_iter().map(|path| (path, "prefix")).chain(
            objects
                .into_iter()
                .filter_map(|(path, _, _)| path.map(|path| (path, "object"))),
        ) {
            let is_prefix = kind == "prefix";
            if !path.starts_with(prefix) || !key_in_scope(&self.config.prefix, path, is_prefix) {
                continue;
            }
            let selectable = is_prefix || format(path).is_some();
            let selector = make_selector("v1", &json!({"kind":kind,"path":path}))?;
            entries.push(SourceEntry {
                display_name: path
                    .trim_end_matches('/')
                    .rsplit('/')
                    .next()
                    .unwrap_or(path)
                    .into(),
                category: kind.into(),
                selector: selector.into(),
                selectable,
                ..Default::default()
            });
        }
        Ok(BrowseSourcesResponse {
            entries,
            next_page_token: result
                .next_continuation_token()
                .unwrap_or_default()
                .as_bytes()
                .to_vec(),
            ..Default::default()
        })
    }

    async fn inspect(
        &self,
        selector: &Selector,
        context: &AttemptContext,
    ) -> Result<InspectSourceResponse> {
        let selection = self.selection(selector)?;
        let client = self.client(context).await?;
        let result = self
            .versions(&client, &selection.path, &(None, None), 100, context)
            .await?;
        inspect_versions(&selection, &result)
    }
}

fn inspect_versions(
    selection: &Selection,
    result: &ListObjectVersionsOutput,
) -> Result<InspectSourceResponse> {
    let mut formats = std::collections::BTreeSet::new();
    let mut bytes = 0u64;
    let mut objects = 0u64;
    for entry in result
        .versions()
        .iter()
        .filter(|entry| entry.is_latest() == Some(true))
    {
        let (Some(key), Some(size)) = (
            entry.key(),
            entry.size().and_then(|value| u64::try_from(value).ok()),
        ) else {
            return Err(Failure::corrupted("invalid S3 object version metadata"));
        };
        if !selected(selection, key) || key.ends_with('/') {
            continue;
        }
        bytes = bytes
            .checked_add(size)
            .ok_or_else(|| Failure::corrupted("S3 size estimate overflow"))?;
        objects += 1;
        if let Some((kind, _)) = format(key) {
            formats.insert(kind.to_owned());
        }
    }
    let complete = result.is_truncated() == Some(false);
    Ok(InspectSourceResponse {
        detected_formats: formats.into_iter().collect(),
        metadata: SourceMetadata {
            estimated_bytes: complete.then_some(bytes),
            estimated_objects: complete.then_some(objects),
            basis: "s3-version-list-metadata".into(),
            ..Default::default()
        }
        .into(),
        ..Default::default()
    })
}

#[async_trait]
impl PartitionedSource for S3 {
    async fn plan(
        &self,
        input: &ExecutionInput,
        partitions: &mut PartitionWriter,
        context: &AttemptContext,
    ) -> Result<PlanDefinition> {
        let consistency = Consistency::VersionedMembership.into();
        if !input
            .planning_options
            .accepted_consistency
            .contains(&consistency)
        {
            return Err(Failure::new(
                ErrorCode::FailedPrecondition,
                "SOURCE_VIEW_UNSUPPORTED",
                "S3 lists versioned membership without an atomic snapshot",
            ));
        }
        if !input.planning_options.projected_source_fields.is_empty() {
            return Err(Failure::invalid(
                "PROJECTION_UNSUPPORTED",
                "S3 original-file scans require complete source files",
            ));
        }
        let selection = self.selection(&input.selector)?;
        let client = self.client(context).await?;
        let source_identity = self.source_identity(&selection.path);
        let mut markers = (None, None);
        let mut previous_key = None::<String>;
        let mut digest = Sha256::new();
        digest.update(b"prokrust-s3-membership-v1\0");
        loop {
            let page = self
                .versions(&client, &selection.path, &markers, 1000, context)
                .await?;
            for entry in page
                .versions()
                .iter()
                .filter(|entry| entry.is_latest() == Some(true))
            {
                let key = entry.key().ok_or_else(source_changed)?;
                if !selected(&selection, key) || key.ends_with('/') {
                    continue;
                }
                if !key_in_scope(&self.config.prefix, key, false)
                    || !versioned(entry.version_id())
                    || previous_key
                        .as_deref()
                        .is_some_and(|previous| previous >= key)
                {
                    return Err(source_changed());
                }
                if format(key).is_none() {
                    return Err(Failure::invalid(
                        "SOURCE_FORMAT_UNSUPPORTED",
                        "S3 membership contains a file with unsupported format or compression",
                    ));
                }
                let object = Object {
                    key: key.into(),
                    version: entry.version_id().expect("non-null version").into(),
                    etag: entry.e_tag().ok_or_else(source_changed)?.into(),
                    size: entry
                        .size()
                        .and_then(|size| u64::try_from(size).ok())
                        .ok_or_else(source_changed)?,
                };
                let descriptor =
                    serde_json_canonicalizer::to_vec(&object).map_err(|_| source_changed())?;
                digest.update((descriptor.len() as u64).to_be_bytes());
                digest.update(&descriptor);
                partitions
                    .append(descriptor, Some(object.size), None)
                    .await?;
                previous_key = Some(object.key);
            }
            if selection.kind == SelectionKind::Object && previous_key.is_some()
                || page.is_truncated() == Some(false)
            {
                break;
            }
            let next = (
                page.next_key_marker().map(str::to_owned),
                page.next_version_id_marker().map(str::to_owned),
            );
            if page.is_truncated() != Some(true)
                || next.0.is_none()
                || next == markers
                || markers
                    .0
                    .as_ref()
                    .zip(next.0.as_ref())
                    .is_some_and(|(old, new)| old > new)
            {
                return Err(source_changed());
            }
            markers = next;
        }
        if selection.kind == SelectionKind::Object && previous_key.is_none() {
            return Err(Failure::new(
                ErrorCode::NotFound,
                "SOURCE_NOT_FOUND",
                "selected S3 object is missing",
            ));
        }
        let snapshot_descriptor = hex::encode(digest.finalize()).into_bytes();
        let source_view = match input.planning_options.required_source_view.as_option() {
            Some(view)
                if view.consistency == consistency
                    && view.source_identity == source_identity
                    && view.snapshot_descriptor == snapshot_descriptor =>
            {
                view.clone()
            }
            Some(_) => return Err(source_changed()),
            None => SourceView {
                consistency,
                source_identity,
                snapshot_descriptor,
                resolved_at: now().into(),
                ..Default::default()
            },
        };
        Ok(PlanDefinition {
            source_view,
            output_kind: OutputKind::OriginalFiles,
            schema: None,
            max_parallelism: 1024,
            release_descriptor: Bytes::new(),
            projected_source_fields: Vec::new(),
        })
    }

    async fn stage(
        &self,
        _plan: &ScanPlan,
        partition: &Partition,
        output: &mut OutputWriter,
        context: &AttemptContext,
    ) -> Result<()> {
        let object: Object =
            serde_json::from_slice(&partition.read_descriptor).map_err(|_| source_changed())?;
        if !key_in_scope(&self.config.prefix, &object.key, false)
            || !versioned(Some(&object.version))
        {
            return Err(source_changed());
        }
        let (kind, compression) = format(&object.key).ok_or_else(source_changed)?;
        context.require_source_capacity(object.size)?;
        let client = self.client(context).await?;
        context.source_request()?;
        let response = client
            .get_object()
            .bucket(&self.config.bucket)
            .key(&object.key)
            .version_id(&object.version)
            .expected_bucket_owner(&self.config.bucket_owner)
            .if_match(&object.etag)
            .send()
            .await
            .map_err(source_error)?;
        if response.version_id() != Some(&object.version)
            || response.e_tag() != Some(&object.etag)
            || response
                .content_length()
                .and_then(|size| u64::try_from(size).ok())
                != Some(object.size)
        {
            return Err(source_changed());
        }
        let source = self.source_object(&object);
        let mut body = response.body;
        output.original(OriginalInput { source, format: kind.into(), compression: compression.into() },
            Box::pin(async_stream::try_stream! {
                while let Some(chunk) = body.next().await {
                    let chunk = chunk.map_err(|_| Failure::unavailable("SOURCE_READ_INTERRUPTED", "S3 object body was interrupted"))?;
                    context.source_bytes(chunk.len() as u64)?;
                    yield chunk;
                }
            })).await
    }

    async fn release(&self, _input: &ExecutionInput, _plan: Option<&ScanPlan>) -> Result<()> {
        // S3 version pins create no upstream resources.
        Ok(())
    }
}

impl S3 {
    fn source_object(&self, object: &Object) -> SourceObject {
        let original_locator = locator(&self.config.bucket, &object.key);
        let source_id = sha256_hex(
            format!(
                "{}\0{original_locator}\0{}",
                self.config.bucket_owner, object.version
            )
            .as_bytes(),
        );
        SourceObject {
            source_id,
            original_locator,
            version: object.version.clone(),
            original_size_bytes: Some(object.size),
            ..Default::default()
        }
    }
}

async fn credential(path: &Path, name: &str, optional: bool) -> Result<Option<String>> {
    match tokio::fs::read_to_string(path.join(name)).await {
        Ok(value) if value.len() <= 16 * 1024 && !value.trim().is_empty() => {
            Ok(Some(value.trim().to_owned()))
        }
        Err(error) if optional && error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        _ => Err(invalid_credentials()),
    }
}

fn jsonschema_for_config(config: &Config) -> Result<bool> {
    // This is the same packaged schema the controller enforces on admitted specs.
    let value: Value = serde_json::to_value(config).map_err(|_| invalid_config())?;
    let validator = SelectorSchemas::new([("config-v1", CONNECTION_SCHEMA)])?;
    Ok(validator
        .validate(&make_selector("config-v1", &value)?)
        .is_ok())
}

fn charge_metadata(context: &AttemptContext, value: &impl Serialize) -> Result<()> {
    let bytes = serde_json::to_vec(value)
        .map_err(|_| Failure::corrupted("invalid source metadata representation"))?;
    context.source_bytes(bytes.len() as u64)
}

fn selected(selection: &Selection, key: &str) -> bool {
    match selection.kind {
        SelectionKind::Prefix => key.starts_with(&selection.path),
        SelectionKind::Object => key == selection.path,
    }
}

fn key_in_scope(root: &str, key: &str, prefix: bool) -> bool {
    let canonical = !key.starts_with('/')
        && !key.contains(['\0', '\\'])
        && key
            .trim_end_matches('/')
            .split('/')
            .all(|part| part != "." && part != ".." && (!part.is_empty() || key.is_empty()));
    canonical
        && key.len() <= 1024
        && key.starts_with(root)
        && if prefix {
            key.is_empty() || key.ends_with('/')
        } else {
            !key.is_empty() && !key.ends_with('/')
        }
}

fn versioned(version: Option<&str>) -> bool {
    version.is_some_and(|version| !version.is_empty() && version != "null")
}

fn locator(bucket: &str, key: &str) -> String {
    format!("s3://{bucket}/{}", utf8_percent_encode(key, PATH_ESCAPE))
}

fn format(key: &str) -> Option<(&'static str, &'static str)> {
    let key = key.to_ascii_lowercase();
    let (stem, compression) = key
        .strip_suffix(".gz")
        .map_or((key.as_str(), "none"), |stem| (stem, "gzip"));
    let kind = match stem.rsplit_once('.')?.1 {
        "csv" => "csv",
        "tsv" => "tsv",
        "parquet" if compression == "none" => "parquet",
        _ => return None,
    };
    Some((kind, compression))
}

fn invalid_config() -> Failure {
    Failure::invalid(
        "SOURCE_CONFIG_INVALID",
        "invalid immutable S3 connection configuration",
    )
}

fn invalid_selection() -> Failure {
    Failure::invalid(
        "SELECTOR_INVALID",
        "S3 selector is outside the admitted prefix or has an invalid path",
    )
}

fn invalid_credentials() -> Failure {
    Failure::new(
        ErrorCode::FailedPrecondition,
        "SOURCE_CREDENTIALS_UNAVAILABLE",
        "mounted S3 credentials are unavailable",
    )
}

fn source_changed() -> Failure {
    Failure::new(
        ErrorCode::FailedPrecondition,
        "SOURCE_CHANGED",
        "S3 object membership or pinned version changed",
    )
}

fn source_error<E: ProvideErrorMetadata, R>(error: SdkError<E, R>) -> Failure {
    match error
        .as_service_error()
        .and_then(ProvideErrorMetadata::code)
    {
        Some("NoSuchKey" | "NoSuchVersion" | "PreconditionFailed" | "MethodNotAllowed") => {
            source_changed()
        }
        Some(
            "AccessDenied"
            | "InvalidAccessKeyId"
            | "SignatureDoesNotMatch"
            | "ExpiredToken"
            | "InvalidClientTokenId",
        ) => Failure::new(
            ErrorCode::PermissionDenied,
            "SOURCE_ACCESS_DENIED",
            "AWS rejected the admitted source credentials or resource scope",
        ),
        Some("NoSuchBucket") => Failure::new(
            ErrorCode::NotFound,
            "SOURCE_NOT_FOUND",
            "configured S3 bucket is missing",
        ),
        Some(
            "SlowDown" | "Throttling" | "ServiceUnavailable" | "InternalError" | "RequestTimeout",
        )
        | None => Failure::unavailable("SOURCE_UNAVAILABLE", "AWS source request did not complete"),
        Some(_) => Failure::new(
            ErrorCode::FailedPrecondition,
            "SOURCE_REQUEST_REJECTED",
            "AWS rejected the source request",
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config() -> Config {
        serde_json::from_value(json!({
            "bucket":"data-bucket","region":"us-east-1","prefix":"tenant/","bucketOwner":"012345678901",
            "expectedPrincipalArn":"arn:aws:iam::012345678901:role/s3-reader","credentialsSecretRef":{"name":"source-credentials"}
        })).unwrap()
    }

    #[test]
    fn native_source_identity_distinguishes_versions_and_escapes_locators() {
        let source = S3::new(config()).unwrap();
        let mut object = Object {
            key: "tenant/year=2026/a ?#%.csv.gz".into(),
            version: "v1".into(),
            etag: "etag".into(),
            size: 27,
        };
        let first = source.source_object(&object);
        object.version = "v2".into();
        let second = source.source_object(&object);
        assert_eq!(
            first.original_locator,
            "s3://data-bucket/tenant/year=2026/a%20%3F%23%25.csv.gz"
        );
        assert_eq!(first.original_locator, second.original_locator);
        assert_ne!(first.source_id, second.source_id);
        assert_eq!(first.original_size_bytes, Some(27));
        assert_eq!(format(&object.key), Some(("csv", "gzip")));
        assert!(!versioned(Some("null")));
    }

    #[test]
    fn listing_inspection_does_not_treat_modification_as_observation() {
        let result = ListObjectVersionsOutput::builder()
            .is_truncated(false)
            .versions(
                aws_sdk_s3::types::ObjectVersion::builder()
                    .key("tenant/file.csv")
                    .version_id("v1")
                    .is_latest(true)
                    .size(512)
                    .last_modified(aws_sdk_s3::primitives::DateTime::from_secs(1_700_000_000))
                    .build(),
            )
            .build();
        let selection = Selection {
            kind: SelectionKind::Prefix,
            path: "tenant/".into(),
        };
        let inspection = inspect_versions(&selection, &result).unwrap();
        assert_eq!(inspection.detected_formats, ["csv"]);
        assert_eq!(inspection.metadata.estimated_objects, Some(1));
        assert_eq!(inspection.metadata.estimated_bytes, Some(512));
        assert!(!inspection.metadata.observed_at.is_set());
    }

    #[test]
    fn selection_cannot_escape_the_connection_prefix() {
        let source = S3::new(config()).unwrap();
        for path in ["tenant2/file.csv", "tenant/../file.csv", "/tenant/file.csv"] {
            let selector = make_selector("v1", &json!({"kind":"object","path":path})).unwrap();
            assert!(source.selection(&selector).is_err());
        }
        let selector = make_selector(
            "v1",
            &json!({"kind":"object","path":"tenant/path/file.csv"}),
        )
        .unwrap();
        assert!(source.selection(&selector).is_ok());
    }
}
