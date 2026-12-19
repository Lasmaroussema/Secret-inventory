//! AWS connector: Secrets Manager and Systems Manager Parameter Store.
//!
//! Discovery is metadata-only by default (names, ARNs, tags, rotation settings).
//! With `read_values: true`, `GetSecretValue` and `GetParameter(WithDecryption)`
//! are called to fingerprint values. Every API call is a read-only `List`,
//! `Describe` or `Get`.
//!
//! Minimum IAM permissions for metadata discovery:
//! `secretsmanager:ListSecrets`, `secretsmanager:DescribeSecret`,
//! `ssm:DescribeParameters`, `ssm:ListTagsForResource`, `sts:GetCallerIdentity`;
//! add `secretsmanager:GetSecretValue` and `ssm:GetParameter` to read values.

use std::collections::BTreeMap;
use std::sync::Mutex;
use std::time::Instant;

use async_trait::async_trait;
use aws_config::BehaviorVersion;
use aws_sdk_secretsmanager::Client as SecretsManager;
use aws_sdk_ssm::types::{ParameterStringFilter, ParameterType, ResourceTypeForTagging};
use aws_sdk_ssm::Client as Ssm;
use aws_sdk_sts::Client as Sts;
use chrono::{DateTime, Utc};
use zeroize::Zeroizing;

use crate::connectors::base::{AuthInfo, Connector, Discovery, ScanContext};
use crate::core::detection::{classify_blob, Classified};
use crate::error::{Error, Result};
use crate::models::common::storage_kinds::{AWS_PARAMETER_STORE, AWS_SECRETS_MANAGER};
use crate::models::common::{epoch_to_utc, CredentialType, OccurrenceKind};
use crate::models::{Evidence, RawOccurrence, Source};

/// Upper bound on pages followed per list operation.
const MAX_PAGES: usize = 200;
const PAGE_SIZE: i32 = 50;

/// Flatten an SDK error into a single line without logging request payloads.
fn sdk_error(what: &str, error: &(dyn std::error::Error + 'static)) -> Error {
    let mut text = String::new();
    let mut source: Option<&(dyn std::error::Error + 'static)> = Some(error);
    while let Some(current) = source {
        let message = current.to_string();
        if !message.is_empty() {
            if !text.is_empty() {
                text.push_str(": ");
            }
            text.push_str(&message);
        }
        source = current.source();
    }
    Error::Connector(format!("{what}: {text}"))
}

/// Short classification of an SDK error for notes.
fn error_kind(error: &(dyn std::error::Error + 'static)) -> String {
    let mut source: Option<&(dyn std::error::Error + 'static)> = Some(error);
    let mut last = error.to_string();
    while let Some(current) = source {
        last = current.to_string();
        source = current.source();
    }
    last.chars().take(160).collect()
}

/// Build an occurrence common to both AWS services.
#[allow(clippy::too_many_arguments)]
fn occurrence(
    storage_kind: &'static str,
    resource_type: &str,
    resource_id: &str,
    location: &str,
    field: Option<String>,
    kind: OccurrenceKind,
    credential_type: CredentialType,
    secret: Option<Zeroizing<String>>,
    mut tags: BTreeMap<String, String>,
    mut metadata: BTreeMap<String, String>,
    timing: &Timing,
    account: &str,
    region: Option<&str>,
    method: &str,
    limitation: &str,
    now: DateTime<Utc>,
) -> RawOccurrence {
    tags.retain(|key, value| !key.trim().is_empty() && !value.trim().is_empty());
    RawOccurrence {
        provider: AwsConnector::PROVIDER.to_string(),
        storage_kind: storage_kind.to_string(),
        kind: Some(kind),
        resource_type: resource_type.to_string(),
        resource_id: resource_id.to_string(),
        location: location.to_string(),
        field,
        secret,
        credential_type: Some(credential_type),
        tags,
        account: Some(account.to_string()),
        region: region.map(str::to_string),
        created_at: timing.created_at,
        modified_at: timing.modified_at,
        last_rotated_at: timing.last_rotated_at,
        rotation_interval_days: timing.rotation_interval_days,
        metadata: {
            metadata.retain(|_, value| !value.is_empty());
            metadata
        },
        evidence: vec![
            Evidence::new(
                "identity",
                "aws",
                crate::models::Confidence::High,
                method,
                now,
            )
            .limited(limitation),
            Evidence::new(
                "location",
                "aws",
                crate::models::Confidence::High,
                "aws-api:metadata",
                now,
            ),
        ],
        ..Default::default()
    }
}

/// Record that the run stopped at `max_resources`, which leaves the requested
/// scope partly uncovered.
fn resource_limit(discovery: &mut Discovery, max_resources: usize) {
    discovery.partial = true;
    discovery.note(format!(
        "stopped at {max_resources} resources (resource limit)"
    ));
}

#[derive(Default, Clone, Copy)]
struct Timing {
    created_at: Option<DateTime<Utc>>,
    modified_at: Option<DateTime<Utc>>,
    last_rotated_at: Option<DateTime<Utc>>,
    rotation_interval_days: Option<u32>,
}

pub struct AwsConnector {
    source: Source,
    /// `(account, caller ARN)`, filled by `authenticate`.
    identity: Mutex<Option<(String, String)>>,
    /// Test-only: a ready-made configuration that points the clients at a mock API.
    #[cfg(test)]
    test_config: Option<aws_config::SdkConfig>,
}

impl AwsConnector {
    pub const PROVIDER: &'static str = "aws";

    pub fn new(source: &Source) -> Self {
        AwsConnector {
            source: source.clone(),
            identity: Mutex::new(None),
            #[cfg(test)]
            test_config: None,
        }
    }

    fn services(&self) -> Vec<String> {
        let services = self.source.opt_list("services");
        if services.is_empty() {
            vec!["secretsmanager".to_string(), "ssm".to_string()]
        } else {
            services
        }
    }

    async fn config(&self) -> aws_config::SdkConfig {
        #[cfg(test)]
        if let Some(config) = &self.test_config {
            return config.clone();
        }
        let loader = aws_config::defaults(BehaviorVersion::latest());
        let loader = match self.source.opt_str("profile") {
            Some(profile) => loader.profile_name(profile),
            None => loader,
        };
        let loader = match self.source.opt_str("region") {
            Some(region) => loader.region(aws_sdk_sts::config::Region::new(region)),
            None => loader,
        };
        loader.load().await
    }

    async fn identify(&self, config: &aws_config::SdkConfig) -> Result<(String, String)> {
        let identity = Sts::new(config)
            .get_caller_identity()
            .send()
            .await
            .map_err(|error| sdk_error("STS GetCallerIdentity", &error))?;
        Ok((
            identity.account().unwrap_or("").to_string(),
            identity.arn().unwrap_or("").to_string(),
        ))
    }

    async fn secrets_manager(
        &self,
        config: &aws_config::SdkConfig,
        ctx: &ScanContext<'_>,
        discovery: &mut Discovery,
        remaining: &mut usize,
    ) -> Result<()> {
        let client = SecretsManager::new(config);
        let read_values = self.source.opt_bool("read_values", false);
        let (account, _) = self
            .identity
            .lock()
            .expect("aws identity mutex")
            .clone()
            .unwrap_or_default();
        let region = config.region().map(|region| region.to_string());
        let mut token: Option<String> = None;
        let mut pages = 0;
        let mut listed = 0;
        let mut values_read = 0;

        'pages: loop {
            pages += 1;
            if pages > MAX_PAGES {
                discovery.partial = true;
                discovery.note(format!("Secrets Manager: stopped after {MAX_PAGES} pages"));
                break;
            }
            let mut request = client.list_secrets();
            if let Some(token) = &token {
                request = request.next_token(token);
            }
            let page = request
                .send()
                .await
                .map_err(|error| sdk_error("Secrets Manager ListSecrets", &error))?;
            for secret in page.secret_list() {
                if *remaining == 0 {
                    resource_limit(discovery, ctx.max_resources);
                    break 'pages;
                }
                *remaining -= 1;
                listed += 1;
                let name = secret.name().unwrap_or("").to_string();
                let arn = secret.arn().unwrap_or("").to_string();
                let resource_id = if arn.is_empty() {
                    name.clone()
                } else {
                    arn.clone()
                };
                let mut tags = BTreeMap::new();
                for tag in secret.tags() {
                    tags.insert(
                        tag.key().unwrap_or("").to_string(),
                        tag.value().unwrap_or("").to_string(),
                    );
                }
                let mut timing = Timing {
                    created_at: secret
                        .created_date()
                        .and_then(|date| epoch_to_utc(date.secs())),
                    modified_at: secret
                        .last_changed_date()
                        .and_then(|date| epoch_to_utc(date.secs())),
                    last_rotated_at: secret
                        .last_rotated_date()
                        .and_then(|date| epoch_to_utc(date.secs())),
                    rotation_interval_days: None,
                };
                let mut metadata = BTreeMap::new();
                metadata.insert("secret_name".to_string(), name.clone());
                metadata.insert(
                    "rotation_enabled".to_string(),
                    secret.rotation_enabled().unwrap_or(false).to_string(),
                );

                // Rotation details require DescribeSecret; a failure here is not fatal.
                match client
                    .describe_secret()
                    .secret_id(&resource_id)
                    .send()
                    .await
                {
                    Ok(details) => {
                        if let Some(rules) = details.rotation_rules() {
                            if let Some(days) = rules.automatically_after_days() {
                                if days > 0 {
                                    timing.rotation_interval_days = Some(days as u32);
                                    metadata.insert(
                                        "rotation_interval_days".to_string(),
                                        days.to_string(),
                                    );
                                }
                            }
                        }
                        if let Some(date) = details.last_rotated_date() {
                            timing.last_rotated_at = epoch_to_utc(date.secs());
                        }
                        if let Some(date) = details.created_date() {
                            timing.created_at = epoch_to_utc(date.secs());
                        }
                        for (key, value) in [
                            ("kms_key_id", details.kms_key_id()),
                            ("owning_service", details.owning_service()),
                            ("rotation_lambda_arn", details.rotation_lambda_arn()),
                        ] {
                            if let Some(value) = value {
                                metadata.insert(key.to_string(), value.to_string());
                            }
                        }
                    }
                    Err(error) => {
                        discovery.note(format!(
                            "secret {name}: rotation metadata unavailable ({})",
                            error_kind(&error)
                        ));
                    }
                }

                let mut occurrences = Vec::new();
                if read_values {
                    match client
                        .get_secret_value()
                        .secret_id(&resource_id)
                        .version_stage("AWSCURRENT")
                        .send()
                        .await
                    {
                        Ok(value) => {
                            let mut found = false;
                            if let Some(text) = value.secret_string() {
                                let text = Zeroizing::new(text.to_string());
                                for classified in
                                    classify_blob("secret_string", &text, ctx.detector, true)
                                {
                                    occurrences.push(value_of(
                                        &classified,
                                        AWS_SECRETS_MANAGER,
                                        "aws_secretsmanager_secret",
                                        &resource_id,
                                        &name,
                                        &tags,
                                        &metadata,
                                        timing,
                                        &account,
                                        region.as_deref(),
                                        ctx.now,
                                    ));
                                    found = true;
                                }
                            }
                            if !found {
                                if let Some(blob) = value.secret_binary() {
                                    let bytes = Zeroizing::new(blob.clone().into_inner());
                                    if let Ok(text) = String::from_utf8(bytes.to_vec()) {
                                        let text = Zeroizing::new(text);
                                        for classified in classify_blob(
                                            "secret_binary",
                                            &text,
                                            ctx.detector,
                                            true,
                                        ) {
                                            occurrences.push(value_of(
                                                &classified,
                                                AWS_SECRETS_MANAGER,
                                                "aws_secretsmanager_secret",
                                                &resource_id,
                                                &name,
                                                &tags,
                                                &metadata,
                                                timing,
                                                &account,
                                                region.as_deref(),
                                                ctx.now,
                                            ));
                                            found = true;
                                        }
                                    }
                                }
                            }
                            if found {
                                values_read += 1;
                            }
                        }
                        Err(error) => {
                            discovery.note(format!(
                                "secret {name}: value not readable ({})",
                                error_kind(&error)
                            ));
                        }
                    }
                }
                if occurrences.is_empty() {
                    occurrences.push(occurrence(
                        AWS_SECRETS_MANAGER,
                        "aws_secretsmanager_secret",
                        &resource_id,
                        &name,
                        None,
                        OccurrenceKind::Reference,
                        CredentialType::GenericSecret,
                        None,
                        tags,
                        metadata,
                        &timing,
                        &account,
                        region.as_deref(),
                        "aws-api:metadata",
                        if read_values {
                            "No value of this secret matched a known credential key or format; only metadata was recorded."
                        } else {
                            "Secret values were not read (read_values = false); correlation with other copies is unknown."
                        },
                        ctx.now,
                    ));
                }
                discovery.occurrences.extend(occurrences);
            }
            token = page.next_token().map(str::to_string);
            if token.is_none() {
                break;
            }
        }
        discovery.event(
            "Secrets Manager ListSecrets",
            "ok",
            Some(format!("{listed} secrets, {values_read} values read")),
        );
        Ok(())
    }

    async fn parameter_store(
        &self,
        config: &aws_config::SdkConfig,
        ctx: &ScanContext<'_>,
        discovery: &mut Discovery,
        remaining: &mut usize,
    ) -> Result<()> {
        let client = Ssm::new(config);
        let read_values = self.source.opt_bool("read_values", false);
        let (account, _) = self
            .identity
            .lock()
            .expect("aws identity mutex")
            .clone()
            .unwrap_or_default();
        let region = config.region().map(|region| region.to_string());
        let filter = ParameterStringFilter::builder()
            .key("Type")
            .option("Equals")
            .values("SecureString")
            .build()
            .map_err(|error| Error::Other(format!("internal SDK error: {error}")))?;
        let mut token: Option<String> = None;
        let mut pages = 0;
        let mut listed = 0;
        let mut values_read = 0;

        'pages: loop {
            pages += 1;
            if pages > MAX_PAGES {
                discovery.partial = true;
                discovery.note(format!("Parameter Store: stopped after {MAX_PAGES} pages"));
                break;
            }
            let mut request = client
                .describe_parameters()
                .parameter_filters(filter.clone())
                .max_results(PAGE_SIZE);
            if let Some(token) = &token {
                request = request.next_token(token);
            }
            let page = request
                .send()
                .await
                .map_err(|error| sdk_error("SSM DescribeParameters", &error))?;
            for parameter in page.parameters() {
                if parameter.r#type() != Some(&ParameterType::SecureString) {
                    continue;
                }
                if *remaining == 0 {
                    resource_limit(discovery, ctx.max_resources);
                    break 'pages;
                }
                *remaining -= 1;
                listed += 1;
                let name = parameter.name().unwrap_or("").to_string();
                let resource_id = parameter
                    .arn()
                    .filter(|arn| !arn.is_empty())
                    .unwrap_or(&name)
                    .to_string();
                let timing = Timing {
                    modified_at: parameter
                        .last_modified_date()
                        .and_then(|date| epoch_to_utc(date.secs())),
                    ..Timing::default()
                };
                let mut metadata = BTreeMap::new();
                metadata.insert("version".to_string(), parameter.version().to_string());
                if let Some(tier) = parameter.tier() {
                    metadata.insert("tier".to_string(), tier.as_str().to_string());
                }
                let mut tags = BTreeMap::new();
                match client
                    .list_tags_for_resource()
                    .resource_type(ResourceTypeForTagging::Parameter)
                    .resource_id(&name)
                    .send()
                    .await
                {
                    Ok(output) => {
                        for tag in output.tag_list() {
                            tags.insert(tag.key().to_string(), tag.value().to_string());
                        }
                    }
                    Err(error) => {
                        discovery.note(format!(
                            "parameter {name}: tags unavailable ({})",
                            error_kind(&error)
                        ));
                    }
                }

                let mut occurrences = Vec::new();
                if read_values {
                    match client
                        .get_parameter()
                        .name(&name)
                        .with_decryption(true)
                        .send()
                        .await
                    {
                        Ok(output) => {
                            if let Some(text) =
                                output.parameter().and_then(|parameter| parameter.value())
                            {
                                let text = Zeroizing::new(text.to_string());
                                for classified in classify_blob("value", &text, ctx.detector, true)
                                {
                                    occurrences.push(value_of(
                                        &classified,
                                        AWS_PARAMETER_STORE,
                                        "aws_ssm_parameter",
                                        &resource_id,
                                        &name,
                                        &tags,
                                        &metadata,
                                        timing,
                                        &account,
                                        region.as_deref(),
                                        ctx.now,
                                    ));
                                    values_read += 1;
                                }
                            }
                        }
                        Err(error) => {
                            discovery.note(format!(
                                "parameter {name}: value not readable ({})",
                                error_kind(&error)
                            ));
                        }
                    }
                }
                if occurrences.is_empty() {
                    occurrences.push(occurrence(
                        AWS_PARAMETER_STORE,
                        "aws_ssm_parameter",
                        &resource_id,
                        &name,
                        None,
                        OccurrenceKind::Reference,
                        CredentialType::GenericSecret,
                        None,
                        tags,
                        metadata,
                        &timing,
                        &account,
                        region.as_deref(),
                        "aws-api:metadata",
                        if read_values {
                            "No value of this parameter matched a known credential key or format; only metadata was recorded."
                        } else {
                            "Parameter values were not read (read_values = false); correlation with other copies is unknown."
                        },
                        ctx.now,
                    ));
                }
                discovery.occurrences.extend(occurrences);
            }
            token = page.next_token().map(str::to_string);
            if token.is_none() {
                break;
            }
        }
        discovery.event(
            "SSM DescribeParameters",
            "ok",
            Some(format!(
                "{listed} SecureString parameters, {values_read} values read"
            )),
        );
        Ok(())
    }
}

/// A classified value of an AWS secret or parameter.
#[allow(clippy::too_many_arguments)]
fn value_of(
    classified: &Classified,
    storage_kind: &'static str,
    resource_type: &'static str,
    resource_id: &str,
    name: &str,
    tags: &BTreeMap<String, String>,
    metadata: &BTreeMap<String, String>,
    timing: Timing,
    account: &str,
    region: Option<&str>,
    now: DateTime<Utc>,
) -> RawOccurrence {
    let mut raw = occurrence(
        storage_kind,
        resource_type,
        resource_id,
        name,
        Some(classified.field.clone()),
        OccurrenceKind::Value,
        classified.credential_type,
        Some(classified.secret.clone()),
        tags.clone(),
        metadata.clone(),
        &timing,
        account,
        region,
        "aws-api:value",
        "Secret value read from the AWS API solely to compute its fingerprint.",
        now,
    );
    raw.identity_hint = classified.identity_hint.clone();
    raw.is_placeholder = classified.is_placeholder;
    raw.metadata.extend(classified.metadata.clone());
    raw
}

#[async_trait]
impl Connector for AwsConnector {
    async fn authenticate(&self) -> Result<AuthInfo> {
        let config = self.config().await;
        let (account, arn) = self.identify(&config).await?;
        *self.identity.lock().expect("aws identity mutex") = Some((account, arn.clone()));
        Ok(AuthInfo {
            identity: Some(arn),
            notes: Vec::new(),
        })
    }

    async fn discover(&self, ctx: &ScanContext<'_>) -> Result<Discovery> {
        let started = Instant::now();
        let config = self.config().await;
        let (account, _) = self
            .identity
            .lock()
            .expect("aws identity mutex")
            .clone()
            .ok_or_else(|| Error::Other("AWS connector used before authentication".to_string()))?;
        let mut discovery = Discovery::default();
        discovery.event(
            "STS GetCallerIdentity",
            "ok",
            Some(format!(
                "account {account}, region {}",
                config
                    .region()
                    .map(|region| region.to_string())
                    .unwrap_or_default()
            )),
        );
        let mut remaining = ctx.max_resources;
        for service in self.services() {
            match service.as_str() {
                "secretsmanager" => self.secrets_manager(&config, ctx, &mut discovery, &mut remaining).await?,
                "ssm" => self.parameter_store(&config, ctx, &mut discovery, &mut remaining).await?,
                other => {
                    return Err(Error::InvalidInput(format!(
                        "source `{}`: unknown AWS service `{other}`; expected `secretsmanager` or `ssm`",
                        self.source.name
                    )))
                }
            }
        }
        if !self.source.opt_bool("read_values", false) {
            discovery.note(
                "metadata-only discovery: secret and parameter values were not read, so these resources \
                 cannot be correlated with copies elsewhere (set `read_values: true` to enable correlation)"
                    .to_string(),
            );
        }
        discovery.event(
            "scan",
            "ok",
            Some(format!(
                "{} occurrences, {} ms",
                discovery.occurrences.len(),
                started.elapsed().as_millis()
            )),
        );
        Ok(discovery)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::connectors::test_support::{source, MockApi, Route};
    use aws_sdk_sts::config::{Credentials, Region, SharedCredentialsProvider};
    use base64::Engine as _;
    use serde_json::json;

    const ACCOUNT: &str = "111122223333";
    const CALLER_ARN: &str = "arn:aws:sts::111122223333:assumed-role/ssi-reader/scan";
    /// 2025-01-01T00:00:00Z.
    const NEW_YEAR_2025: i64 = 1_735_689_600;
    /// 2024-01-01T00:00:00Z.
    const NEW_YEAR_2024: i64 = 1_704_067_200;
    /// Invented values, used only to see them pass through.
    const PASSWORD: &str = "mock-only-db-password-0001-for-tests";
    const API_KEY: &str = "mock-only-api-key-0002-for-tests";

    // Every AWS request here is a `POST /`; the mock tells the calls apart by
    // the request body, and answers with the wire format of each API.

    /// STS speaks the query protocol and answers with XML.
    fn sts_ok() -> Route {
        Route::post(
            "/",
            200,
            format!(
                "<GetCallerIdentityResponse \
                 xmlns=\"https://sts.amazonaws.com/doc/2011-06-15/\">\
                 <GetCallerIdentityResult><Arn>{CALLER_ARN}</Arn>\
                 <UserId>AROAREADER:scan</UserId><Account>{ACCOUNT}</Account>\
                 </GetCallerIdentityResult></GetCallerIdentityResponse>"
            ),
        )
        .when_body("Action=GetCallerIdentity")
        .content_type("text/xml")
    }

    fn secret_arn(name: &str, suffix: &str) -> String {
        format!("arn:aws:secretsmanager:eu-west-1:{ACCOUNT}:secret:{name}-{suffix}")
    }

    /// `ListSecrets` (a page with a next token, then the last page) and
    /// `DescribeSecret` (the rotation details of any secret).
    fn secrets_routes() -> Vec<Route> {
        let kms = "arn:aws:kms:eu-west-1:111122223333:key/11111111-2222-3333-4444-555555555555";
        vec![
            Route::post(
                "/",
                200,
                json!({
                    "SecretList": [
                        {
                            "ARN": secret_arn("prod/api", "AbCdEf"),
                            "Name": "prod/api",
                            "KmsKeyId": kms,
                            "RotationEnabled": true,
                            "LastRotatedDate": 1_734_819_200,
                            "LastChangedDate": NEW_YEAR_2025,
                            "CreatedDate": NEW_YEAR_2024,
                            "Tags": [
                                { "Key": "Environment", "Value": "production" },
                                { "Key": "Team", "Value": "payments" }
                            ]
                        },
                        {
                            "ARN": secret_arn("shared/db", "GhIjKl"),
                            "Name": "shared/db",
                            "RotationEnabled": false,
                            "LastChangedDate": NEW_YEAR_2024,
                            "Tags": [{ "Key": "environment", "Value": "shared" }]
                        }
                    ],
                    "NextToken": "page-2"
                })
                .to_string(),
            ),
            Route::post(
                "/",
                200,
                json!({
                    "SecretList": [{
                        "ARN": secret_arn("legacy/token", "MnOpQr"),
                        "Name": "legacy/token",
                        "CreatedDate": 1_600_000_000,
                        "LastChangedDate": 1_600_000_000
                    }]
                })
                .to_string(),
            )
            .when_body("NextToken"),
            Route::post(
                "/",
                200,
                json!({
                    "ARN": secret_arn("prod/api", "AbCdEf"),
                    "Name": "prod/api",
                    "KmsKeyId": kms,
                    "RotationEnabled": true,
                    "RotationLambdaARN":
                        "arn:aws:lambda:eu-west-1:111122223333:function:ssi-mock-rotator",
                    "RotationRules": { "AutomaticallyAfterDays": 30 },
                    "LastRotatedDate": NEW_YEAR_2025,
                    "CreatedDate": NEW_YEAR_2024,
                    "OwningService": "ssi-mock"
                })
                .to_string(),
            )
            .when_body("SecretId"),
        ]
    }

    /// `DescribeParameters` (a `String` among the `SecureString` parameters, then
    /// the last page), `ListTagsForResource` and `GetParameter` for two parameters.
    fn parameters_routes() -> Vec<Route> {
        vec![
            Route::post(
                "/",
                200,
                json!({
                    "Parameters": [
                        {
                            "Name": "/prod/payments/db_password",
                            "ARN": "arn:aws:ssm:eu-west-1:111122223333:parameter/prod/payments/db_password",
                            "Type": "SecureString",
                            "KeyId": "alias/ssi-mock",
                            "LastModifiedDate": NEW_YEAR_2025,
                            "Version": 3,
                            "Tier": "Standard",
                            "DataType": "text"
                        },
                        {
                            "Name": "/prod/payments/public_note",
                            "ARN": "arn:aws:ssm:eu-west-1:111122223333:parameter/prod/payments/public_note",
                            "Type": "String",
                            "Version": 1
                        }
                    ],
                    "NextToken": "parameters-2"
                })
                .to_string(),
            )
            .when_body("ParameterFilters"),
            Route::post(
                "/",
                200,
                json!({
                    "Parameters": [{
                        "Name": "/shared/api_key",
                        "ARN": "arn:aws:ssm:eu-west-1:111122223333:parameter/shared/api_key",
                        "Type": "SecureString",
                        "LastModifiedDate": NEW_YEAR_2024,
                        "Version": 2
                    }]
                })
                .to_string(),
            )
            .when_body("ParameterFilters")
            .when_body("NextToken"),
            Route::post(
                "/",
                200,
                json!({ "TagList": [{ "Key": "Environment", "Value": "production" }] }).to_string(),
            )
            .when_body("ResourceType"),
            Route::post(
                "/",
                200,
                json!({
                    "Parameter": {
                        "Name": "/prod/payments/db_password",
                        "Type": "SecureString",
                        "Value": PASSWORD,
                        "Version": 3
                    }
                })
                .to_string(),
            )
            .when_body("WithDecryption")
            .when_body("/prod/payments/db_password"),
            Route::post(
                "/",
                200,
                json!({
                    "Parameter": {
                        "Name": "/shared/api_key",
                        "Type": "SecureString",
                        "Value": API_KEY,
                        "Version": 2
                    }
                })
                .to_string(),
            )
            .when_body("WithDecryption")
            .when_body("/shared/api_key"),
        ]
    }

    /// A connector whose AWS clients talk to the mock with invented static
    /// credentials, instead of loading the provider chain.
    fn mock_connector(api: &MockApi, options: &[(&str, serde_json::Value)]) -> AwsConnector {
        let config = aws_config::SdkConfig::builder()
            .behavior_version(BehaviorVersion::latest())
            .region(Region::new("eu-west-1"))
            .credentials_provider(SharedCredentialsProvider::new(Credentials::new(
                "AKIAMOCKMOCKMOCKMOCK",
                "mock-secret-access-key-for-tests",
                None,
                None,
                "mock",
            )))
            .endpoint_url(api.base_url.clone())
            .build();
        AwsConnector {
            source: source("aws", "aws", options),
            identity: Mutex::new(None),
            test_config: Some(config),
        }
    }

    fn detector() -> &'static crate::core::detection::Detector {
        Box::leak(Box::new(crate::core::detection::Detector::new().unwrap()))
    }

    fn context(max_resources: usize) -> ScanContext<'static> {
        ScanContext {
            detector: detector(),
            now: Utc::now(),
            max_resources,
        }
    }

    /// Authenticate against the mock (the caller ARN must come back), then
    /// discover up to `max_resources` resources.
    async fn scan(
        api: &MockApi,
        options: &[(&str, serde_json::Value)],
        max_resources: usize,
    ) -> Discovery {
        let connector = mock_connector(api, options);
        let auth = connector.authenticate().await.unwrap();
        assert_eq!(auth.identity.as_deref(), Some(CALLER_ARN));
        connector.discover(&context(max_resources)).await.unwrap()
    }

    /// Number of requests whose body contains `needle`.
    fn calls(api: &MockApi, needle: &str) -> usize {
        api.bodies
            .lock()
            .unwrap()
            .iter()
            .filter(|body| body.contains(needle))
            .count()
    }

    fn requests(api: &MockApi) -> usize {
        api.hits.lock().unwrap().len()
    }

    fn value_of(occurrence: &RawOccurrence) -> &str {
        occurrence.secret.as_deref().map(String::as_str).unwrap()
    }

    fn locations(discovery: &Discovery) -> Vec<&str> {
        let mut names: Vec<&str> = discovery
            .occurrences
            .iter()
            .map(|occurrence| occurrence.location.as_str())
            .collect();
        names.sort();
        names
    }

    #[tokio::test]
    async fn secrets_manager_is_inventoried_from_metadata_by_default() {
        let mut routes = vec![sts_ok()];
        routes.extend(secrets_routes());
        let api = MockApi::start(routes).await;

        let discovery = scan(&api, &[("services", json!(["secretsmanager"]))], 1_000).await;

        assert!(!discovery.partial, "{:?}", discovery.notes);
        assert_eq!(
            locations(&discovery),
            vec!["legacy/token", "prod/api", "shared/db"]
        );
        for occurrence in &discovery.occurrences {
            assert_eq!(occurrence.provider, "aws");
            assert_eq!(occurrence.storage_kind, AWS_SECRETS_MANAGER);
            assert_eq!(occurrence.resource_type, "aws_secretsmanager_secret");
            assert_eq!(occurrence.kind(), OccurrenceKind::Reference);
            assert!(occurrence.secret.is_none());
            assert_eq!(occurrence.account.as_deref(), Some(ACCOUNT));
            assert_eq!(occurrence.region.as_deref(), Some("eu-west-1"));
        }
        let api_key = discovery
            .occurrences
            .iter()
            .find(|occurrence| occurrence.location == "prod/api")
            .unwrap();
        assert_eq!(api_key.resource_id, secret_arn("prod/api", "AbCdEf"));
        assert_eq!(
            api_key.tags.get("Team").map(String::as_str),
            Some("payments")
        );
        assert_eq!(
            api_key.tags.get("Environment").map(String::as_str),
            Some("production")
        );
        // The rotation interval and the last rotation come from DescribeSecret.
        assert_eq!(api_key.rotation_interval_days, Some(30));
        assert_eq!(
            api_key.last_rotated_at,
            Some(epoch_to_utc(NEW_YEAR_2025).unwrap())
        );
        assert_eq!(
            api_key.created_at,
            Some(epoch_to_utc(NEW_YEAR_2024).unwrap())
        );
        assert_eq!(
            api_key.metadata.get("secret_name").map(String::as_str),
            Some("prod/api")
        );
        assert_eq!(
            api_key.metadata.get("rotation_enabled").map(String::as_str),
            Some("true")
        );
        assert_eq!(
            api_key.metadata.get("owning_service").map(String::as_str),
            Some("ssi-mock")
        );
        assert!(
            discovery
                .notes
                .iter()
                .any(|note| note.starts_with("metadata-only discovery")),
            "{:?}",
            discovery.notes
        );
        // Both pages were followed, every secret was described, no value was requested.
        assert_eq!(requests(&api), 6);
        assert_eq!(calls(&api, "page-2"), 1);
        assert_eq!(calls(&api, "SecretId"), 3);
        assert_eq!(calls(&api, "VersionStage"), 0);
        api.stop();
    }

    #[tokio::test]
    async fn parameter_store_reads_values_only_when_asked() {
        let mut routes = vec![sts_ok()];
        routes.extend(parameters_routes());
        let api = MockApi::start(routes).await;
        let services = ("services", json!(["ssm"]));

        // Default: metadata only.
        let discovery = scan(&api, &[services.clone()], 1_000).await;
        assert!(!discovery.partial, "{:?}", discovery.notes);
        assert_eq!(
            locations(&discovery),
            vec!["/prod/payments/db_password", "/shared/api_key"]
        );
        for occurrence in &discovery.occurrences {
            assert_eq!(occurrence.storage_kind, AWS_PARAMETER_STORE);
            assert_eq!(occurrence.resource_type, "aws_ssm_parameter");
            assert_eq!(occurrence.kind(), OccurrenceKind::Reference);
            assert!(occurrence.secret.is_none());
            assert_eq!(
                occurrence.tags.get("Environment").map(String::as_str),
                Some("production")
            );
        }
        let password = &discovery.occurrences[0];
        assert_eq!(
            password.resource_id,
            "arn:aws:ssm:eu-west-1:111122223333:parameter/prod/payments/db_password"
        );
        assert_eq!(
            password.modified_at,
            Some(epoch_to_utc(NEW_YEAR_2025).unwrap())
        );
        assert_eq!(
            password.metadata.get("version").map(String::as_str),
            Some("3")
        );
        assert_eq!(
            password.metadata.get("tier").map(String::as_str),
            Some("Standard")
        );
        assert_eq!(calls(&api, "WithDecryption"), 0);
        assert_eq!(calls(&api, "ResourceType"), 2);
        assert_eq!(requests(&api), 5);
        assert!(
            discovery
                .notes
                .iter()
                .any(|note| note.starts_with("metadata-only discovery")),
            "{:?}",
            discovery.notes
        );

        // With `read_values`: one value per SecureString parameter.
        let discovery = scan(&api, &[services, ("read_values", json!(true))], 1_000).await;
        assert_eq!(discovery.occurrences.len(), 2);
        for occurrence in &discovery.occurrences {
            assert_eq!(occurrence.kind(), OccurrenceKind::Value);
            assert_eq!(occurrence.field.as_deref(), Some("value"));
        }
        let found = |location: &str| {
            discovery
                .occurrences
                .iter()
                .find(|occurrence| occurrence.location == location)
                .unwrap()
        };
        assert_eq!(value_of(found("/prod/payments/db_password")), PASSWORD);
        assert_eq!(value_of(found("/shared/api_key")), API_KEY);
        assert_eq!(calls(&api, "WithDecryption"), 2);
        assert!(
            !discovery
                .notes
                .iter()
                .any(|note| note.starts_with("metadata-only discovery")),
            "{:?}",
            discovery.notes
        );
        assert!(discovery.audit.iter().any(
            |event| event.detail.as_deref() == Some("2 SecureString parameters, 2 values read")
        ));
        api.stop();
    }

    #[tokio::test]
    async fn secret_values_are_classified_key_by_key() {
        let binary = base64::engine::general_purpose::STANDARD
            .encode("PASSWORD=mock-only-binary-password-0005\n");
        let mut routes = vec![sts_ok()];
        routes.extend(secrets_routes());
        routes.extend([
            // A JSON payload: each entry is its own credential.
            Route::post(
                "/",
                200,
                json!({
                    "Name": "prod/api",
                    "SecretString":
                        "{\"db_password\": \"mock-only-sm-password-0003\", \
                         \"api_token\": \"mock-only-sm-token-0004\"}",
                    "VersionId": "version-1",
                    "VersionStages": ["AWSCURRENT"]
                })
                .to_string(),
            )
            .when_body("VersionStage")
            .when_body("prod/api"),
            // A binary payload that holds text.
            Route::post(
                "/",
                200,
                json!({ "Name": "shared/db", "SecretBinary": binary }).to_string(),
            )
            .when_body("VersionStage")
            .when_body("shared/db"),
            // An empty value.
            Route::post(
                "/",
                200,
                json!({ "Name": "legacy/token", "SecretString": "" }).to_string(),
            )
            .when_body("VersionStage")
            .when_body("legacy/token"),
        ]);
        let api = MockApi::start(routes).await;

        let discovery = scan(
            &api,
            &[
                ("services", json!(["secretsmanager"])),
                ("read_values", json!(true)),
            ],
            1_000,
        )
        .await;

        assert_eq!(calls(&api, "VersionStage"), 3);
        let mut values: Vec<(&str, &str)> = discovery
            .occurrences
            .iter()
            .filter(|occurrence| occurrence.kind() == OccurrenceKind::Value)
            .map(|occurrence| (occurrence.location.as_str(), value_of(occurrence)))
            .collect();
        values.sort();
        assert_eq!(
            values,
            vec![
                ("prod/api", "mock-only-sm-password-0003"),
                ("prod/api", "mock-only-sm-token-0004"),
                ("shared/db", "mock-only-binary-password-0005"),
            ]
        );
        let fields: Vec<&str> = discovery
            .occurrences
            .iter()
            .filter(|occurrence| occurrence.location == "prod/api")
            .filter_map(|occurrence| occurrence.field.as_deref())
            .collect();
        assert!(
            fields.iter().any(|field| field.ends_with("db_password"))
                && fields.iter().any(|field| field.ends_with("api_token")),
            "{fields:?}"
        );
        // The empty secret falls back to a reference that says why.
        let legacy = found(&discovery, "legacy/token");
        assert_eq!(legacy.kind(), OccurrenceKind::Reference);
        assert!(legacy.evidence.iter().any(|evidence| {
            evidence
                .limitations
                .iter()
                .any(|limitation| limitation.starts_with("No value of this secret matched"))
        }));
        assert!(discovery
            .audit
            .iter()
            .any(|event| { event.detail.as_deref() == Some("3 secrets, 2 values read") }));
        api.stop();
    }

    fn found<'a>(discovery: &'a Discovery, location: &str) -> &'a RawOccurrence {
        discovery
            .occurrences
            .iter()
            .find(|occurrence| occurrence.location == location)
            .unwrap()
    }

    #[tokio::test]
    async fn access_denied_reports_the_call_and_never_the_response() {
        const MARKER: &str = "RAW-RESPONSE-MARKER-77aa";

        // STS refuses the identity.
        let api = MockApi::start(vec![Route::post(
            "/",
            403,
            format!(
                "<ErrorResponse><Error><Type>Sender</Type><Code>AccessDenied</Code>\
                 <Message>not authorized to perform: sts:GetCallerIdentity</Message></Error>\
                 <Unmodeled>{MARKER}</Unmodeled></ErrorResponse>"
            ),
        )
        .when_body("Action=GetCallerIdentity")
        .content_type("text/xml")])
        .await;
        let connector = mock_connector(&api, &[("services", json!(["secretsmanager"]))]);
        let error = connector
            .authenticate()
            .await
            .err()
            .expect("authentication must fail")
            .to_string();
        assert!(error.contains("STS GetCallerIdentity"), "{error}");
        assert!(!error.contains(MARKER), "{error}");
        api.stop();

        // The listing is refused: the scan fails with the name of the call.
        let api = MockApi::start(vec![
            sts_ok(),
            Route::post(
                "/",
                403,
                json!({
                    "__type": "AccessDeniedException",
                    "Message": "not authorized to perform: secretsmanager:ListSecrets",
                    "Unmodeled": MARKER
                })
                .to_string(),
            ),
        ])
        .await;
        let connector = mock_connector(&api, &[("services", json!(["secretsmanager"]))]);
        connector.authenticate().await.unwrap();
        let error = connector
            .discover(&context(1_000))
            .await
            .err()
            .expect("the listing must fail")
            .to_string();
        assert!(error.contains("Secrets Manager ListSecrets"), "{error}");
        assert!(!error.contains(MARKER), "{error}");
        api.stop();

        // One unreadable value is a note on the source run, not a failed scan.
        let api = MockApi::start(vec![
            sts_ok(),
            Route::post(
                "/",
                200,
                json!({
                    "SecretList": [{
                        "ARN": secret_arn("prod/api", "AbCdEf"),
                        "Name": "prod/api"
                    }]
                })
                .to_string(),
            ),
            Route::post("/", 200, "{}").when_body("SecretId"),
            Route::post(
                "/",
                400,
                json!({
                    "__type": "AccessDeniedException",
                    "Message": "not allowed to read the value",
                    "Unmodeled": MARKER
                })
                .to_string(),
            )
            .when_body("VersionStage")
            .when_body("SecretId"),
        ])
        .await;
        let discovery = scan(
            &api,
            &[
                ("services", json!(["secretsmanager"])),
                ("read_values", json!(true)),
            ],
            1_000,
        )
        .await;
        assert!(!discovery.partial, "{:?}", discovery.notes);
        assert_eq!(discovery.occurrences.len(), 1);
        assert_eq!(discovery.occurrences[0].kind(), OccurrenceKind::Reference);
        assert!(
            discovery
                .notes
                .iter()
                .any(|note| note.starts_with("secret prod/api: value not readable")),
            "{:?}",
            discovery.notes
        );
        assert!(!discovery.notes.join("\n").contains(MARKER));
        api.stop();
    }

    #[tokio::test]
    async fn the_resource_limit_and_the_page_limit_stop_the_run() {
        // Three secrets and a limit of two: the third is never described and
        // the next page is never requested.
        let api = MockApi::start(vec![
            sts_ok(),
            Route::post(
                "/",
                200,
                json!({
                    "SecretList": [
                        { "ARN": secret_arn("a", "Aaaaaa"), "Name": "a" },
                        { "ARN": secret_arn("b", "Bbbbbb"), "Name": "b" },
                        { "ARN": secret_arn("c", "Cccccc"), "Name": "c" }
                    ],
                    "NextToken": "never-requested"
                })
                .to_string(),
            ),
        ])
        .await;
        let discovery = scan(&api, &[("services", json!(["secretsmanager"]))], 2).await;
        assert_eq!(locations(&discovery), vec!["a", "b"]);
        assert!(discovery.partial);
        assert!(
            discovery
                .notes
                .iter()
                .any(|note| note == "stopped at 2 resources (resource limit)"),
            "{:?}",
            discovery.notes
        );
        assert_eq!(requests(&api), 4);
        assert_eq!(calls(&api, "never-requested"), 0);
        api.stop();

        // A listing that never ends stops at the page limit.
        let api = MockApi::start(vec![
            sts_ok(),
            Route::post(
                "/",
                200,
                json!({ "SecretList": [], "NextToken": "again" }).to_string(),
            ),
        ])
        .await;
        let discovery = scan(&api, &[("services", json!(["secretsmanager"]))], 1_000).await;
        assert!(discovery.occurrences.is_empty());
        assert!(discovery.partial);
        assert!(
            discovery
                .notes
                .iter()
                .any(|note| note == "Secrets Manager: stopped after 200 pages"),
            "{:?}",
            discovery.notes
        );
        assert_eq!(requests(&api), 1 + MAX_PAGES);
        api.stop();
    }

    #[tokio::test]
    async fn both_services_are_scanned_unless_a_subset_is_configured() {
        let api = MockApi::start(vec![sts_ok(), Route::post("/", 200, "{}")]).await;
        let discovery = scan(&api, &[], 1_000).await;
        assert_eq!(calls(&api, "ParameterFilters"), 1);
        assert_eq!(requests(&api), 3);
        let actions: Vec<&str> = discovery
            .audit
            .iter()
            .map(|event| event.action.as_str())
            .collect();
        assert_eq!(
            actions,
            vec![
                "STS GetCallerIdentity",
                "Secrets Manager ListSecrets",
                "SSM DescribeParameters",
                "scan"
            ]
        );
        api.stop();

        let api = MockApi::start(vec![sts_ok()]).await;
        let connector = mock_connector(&api, &[("services", json!(["ec2"]))]);
        connector.authenticate().await.unwrap();
        let error = connector
            .discover(&context(1_000))
            .await
            .err()
            .expect("an unknown service must be rejected")
            .to_string();
        assert!(error.contains("unknown AWS service `ec2`"), "{error}");
        assert_eq!(requests(&api), 1);
        api.stop();
    }
}
