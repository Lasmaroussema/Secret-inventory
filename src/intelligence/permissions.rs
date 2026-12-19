//! Permission analysis.
//!
//! SSI reports *granted* permissions (what policies attach to an identity) and
//! flags overly broad grants. Effective permissions and observed usage need
//! provider-side evaluation and audit logs; when they are unavailable the
//! limitation is stated rather than guessed.

use std::collections::BTreeSet;

use crate::models::Permissions;

/// Services whose full access is treated as excessive for a single credential.
pub const SENSITIVE_SERVICES: &[&str] = &[
    "iam",
    "sts",
    "kms",
    "secretsmanager",
    "s3",
    "ec2",
    "organizations",
    "lambda",
    "cloudformation",
    "rds",
    "dynamodb",
    "eks",
];

/// Actions granted to the credential that are broader than least privilege:
/// a full wildcard or an entire sensitive service.
pub fn excessive_actions(permissions: &Permissions) -> Vec<String> {
    let mut offending: BTreeSet<String> = BTreeSet::new();
    for statement in &permissions.granted {
        if !statement.effect.eq_ignore_ascii_case("allow") {
            continue;
        }
        for action in &statement.actions {
            let action = action.trim();
            let lower = action.to_ascii_lowercase();
            if lower == "*" || lower == "*:*" {
                offending.insert(action.to_string());
                continue;
            }
            if let Some((service, operation)) = lower.split_once(':') {
                if operation == "*" && SENSITIVE_SERVICES.contains(&service) {
                    offending.insert(action.to_string());
                }
            }
        }
    }
    offending.into_iter().collect()
}

/// One-line summary of granted permissions for reports.
pub fn summary(permissions: &Permissions) -> String {
    let actions: BTreeSet<&str> = permissions
        .granted
        .iter()
        .flat_map(|statement| statement.actions.iter().map(String::as_str))
        .collect();
    match actions.len() {
        0 => "no policy statements found".to_string(),
        1..=5 => actions.into_iter().collect::<Vec<_>>().join(", "),
        count => {
            let first: Vec<&str> = actions.iter().take(5).copied().collect();
            format!("{} (+{} more)", first.join(", "), count - 5)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::common::PermissionStatus;
    use crate::models::PermissionStatement;

    fn permissions(statements: Vec<PermissionStatement>) -> Permissions {
        Permissions {
            status: PermissionStatus::Partial,
            source: Some("test".to_string()),
            granted: statements,
            limitations: Vec::new(),
        }
    }

    fn statement(actions: &[&str], resources: &[&str]) -> PermissionStatement {
        PermissionStatement {
            effect: "Allow".to_string(),
            actions: actions.iter().map(|action| action.to_string()).collect(),
            resources: resources
                .iter()
                .map(|resource| resource.to_string())
                .collect(),
        }
    }

    #[test]
    fn wildcards_and_sensitive_services_are_excessive() {
        let broad = permissions(vec![statement(&["*"], &["*"])]);
        assert_eq!(excessive_actions(&broad), vec!["*"]);

        let iam = permissions(vec![statement(&["s3:GetObject", "iam:*"], &["*"])]);
        assert_eq!(excessive_actions(&iam), vec!["iam:*"]);

        let narrow = permissions(vec![statement(
            &["s3:GetObject", "iam:ListUsers"],
            &["arn:aws:s3:::bucket/*"],
        )]);
        assert!(excessive_actions(&narrow).is_empty());
    }

    #[test]
    fn deny_statements_are_not_grants() {
        let mut denied = statement(&["*"], &["*"]);
        denied.effect = "Deny".to_string();
        assert!(excessive_actions(&permissions(vec![denied])).is_empty());
    }
}
