use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub const SUPPORTED_OWASP_CATEGORIES: [(&str, &str); 6] = [
    ("A01", "Broken Access Control"),
    ("A02", "Security Misconfiguration"),
    ("A04", "Cryptographic Failures"),
    ("A05", "Injection"),
    ("A07", "Authentication Failures"),
    ("A09", "Security Logging and Alerting Failures"),
];

pub const EXCLUDED_OWASP_CATEGORIES: [(&str, &str); 4] = [
    ("A03", "Software Supply Chain Failures"),
    ("A06", "Insecure Design"),
    ("A08", "Software or Data Integrity Failures"),
    ("A10", "Mishandling of Exceptional Conditions"),
];

pub fn is_excluded_rule(id: &str) -> bool {
    excluded_owasp_category(id).is_some()
}

pub fn excluded_owasp_category(id: &str) -> Option<&'static str> {
    let id = id.trim();
    if id.eq_ignore_ascii_case("X03-01") {
        return Some("A03");
    }
    let prefix = id.split(['-', ':', ' ']).next().unwrap_or_default();
    EXCLUDED_OWASP_CATEGORIES
        .iter()
        .find_map(|(category, _)| prefix.eq_ignore_ascii_case(category).then_some(*category))
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Observation {
    pub rule: String,
    /// Stable redacted resource or form identity, independent of its observed value.
    pub item: String,
    pub outcome: Outcome,
    pub observed: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Outcome {
    Finding,
    Review,
    Passed,
    Na,
    Insufficient,
}

impl Outcome {
    pub fn label(self) -> &'static str {
        match self {
            Self::Finding => "Finding",
            Self::Review => "Needs review",
            Self::Passed => "Passed this check",
            Self::Na => "Not applicable",
            Self::Insufficient => "Insufficient evidence",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Rule {
    pub id: &'static str,
    pub category: &'static str,
    pub method: &'static str,
    pub name: &'static str,
    pub evidence: &'static str,
    pub remediation: &'static str,
    pub version: &'static str,
    pub inputs: &'static str,
    pub applicability: &'static str,
    pub closure: &'static str,
    pub impact: &'static str,
    pub severity: &'static str,
    pub confidence: &'static str,
    pub implemented: bool,
}

pub fn catalog() -> Vec<Rule> {
    parse_catalog(include_str!("catalog.tsv"))
}

pub fn extensions() -> Vec<Rule> {
    // The separate extension catalog was retired. Imported header rules remain separate.
    Vec::new()
}

pub fn imported_header_rules() -> Vec<Rule> {
    catalog()
        .into_iter()
        .filter(|rule| matches!(rule.id, "A02-01" | "A02-02" | "A02-05" | "A02-06"))
        .chain(parse_catalog(include_str!("imported_headers.tsv")))
        .collect()
}

fn parse_catalog(rows: &'static str) -> Vec<Rule> {
    rows.lines()
        .filter_map(|line| {
            let columns = line.split('\t').collect::<Vec<_>>();
            let &[category, id, method, name, evidence, remediation] = columns.as_slice() else {
                return None;
            };
            let (inputs, applicability, closure, impact, severity) = match id {
                "A02-01" => (
                    "HTTP headers",
                    "Designated download",
                    "A successful response for the same download includes nosniff",
                    "The browser may misinterpret the file type",
                    "Medium",
                ),
                "A02-02" => (
                    "HTTPS headers, HSTS policy",
                    "HTTPS host with a configured minimum max-age",
                    "Valid HSTS meets the original minimum max-age",
                    "The browser may connect over HTTP",
                    "Medium",
                ),
                "A04-01" => (
                    "HTML, final URL",
                    "Document containing a password form",
                    "The same form is present in a document served over HTTPS",
                    "Someone on the network path could alter the form",
                    "High",
                ),
                "A04-02" => (
                    "HTML, final URL",
                    "Password form and its submit controls",
                    "The same form is present and every assessable destination uses HTTPS",
                    "Passwords may be sent over HTTP",
                    "High",
                ),
                "A04-03" => (
                    "HTML, final URL",
                    "HTTPS document declaring script sources",
                    "The same script is declared with an HTTPS destination",
                    "Scripts may be blocked or altered in transit",
                    "Medium",
                ),
                _ => (
                    evidence,
                    evidence,
                    "Review new release evidence for the same item against the decision criteria",
                    name,
                    "Context-dependent",
                ),
            };
            let implemented = matches!(id, "A02-01" | "A02-02" | "A04-01" | "A04-02" | "A04-03");
            Some(Rule {
                id,
                category,
                method,
                name,
                evidence,
                remediation,
                version: "1",
                inputs,
                applicability,
                closure,
                impact,
                severity,
                confidence: if implemented {
                    "Based on directly observed evidence"
                } else {
                    "Requires manual review of evidence"
                },
                implemented,
            })
        })
        .collect()
}

pub struct Round<'a> {
    pub project: &'a str,
    pub target: &'a str,
    pub policy: &'a str,
    pub version: &'a str,
    pub observations: &'a [Observation],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub enum ChangeStatus {
    New,
    Persistent,
    VerifiedFixed,
    NotComparable,
    OutOfScope,
}

impl ChangeStatus {
    pub fn label(self) -> &'static str {
        match self {
            Self::New => "New",
            Self::Persistent => "Persistent",
            Self::VerifiedFixed => "Verified fixed",
            Self::NotComparable => "Not comparable",
            Self::OutOfScope => "Out of scope",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Change {
    pub rule: String,
    pub item: String,
    pub status: ChangeStatus,
}

/// Replay the open findings so a missing observation in an intermediate scan cannot erase one.
pub fn compare(history: &[Round<'_>]) -> Vec<Change> {
    let Some(last) = history.last() else {
        return vec![];
    };
    let mut open = BTreeSet::new();
    let mut excluded = BTreeSet::new();
    let mut changes = BTreeMap::new();
    for round in history
        .iter()
        .filter(|r| r.project == last.project && r.target == last.target)
    {
        changes.clear();
        for &(rule, item, _, _) in &open {
            changes.insert((rule, item), ChangeStatus::NotComparable);
        }
        let mut current = BTreeMap::new();
        for obs in round.observations {
            if is_excluded_rule(&obs.rule) {
                excluded.insert((obs.rule.as_str(), obs.item.as_str()));
                continue;
            }
            let outcome = current
                .entry((obs.rule.as_str(), obs.item.as_str()))
                .or_insert(obs.outcome);
            if *outcome != obs.outcome {
                *outcome = Outcome::Insufficient;
            }
        }
        for ((rule, item), outcome) in current {
            let key = (rule, item, round.version, round.policy);
            match outcome {
                Outcome::Finding => {
                    let status = if !open.insert(key) {
                        ChangeStatus::Persistent
                    } else if changes.contains_key(&(rule, item)) {
                        ChangeStatus::NotComparable
                    } else {
                        ChangeStatus::New
                    };
                    changes.insert((rule, item), status);
                }
                Outcome::Passed
                    if open.remove(&key) && !open.iter().any(|k| k.0 == rule && k.1 == item) =>
                {
                    changes.insert((rule, item), ChangeStatus::VerifiedFixed);
                }
                _ => {}
            }
        }
    }
    for key in excluded {
        changes.insert(key, ChangeStatus::OutOfScope);
    }
    changes
        .into_iter()
        .map(|((rule, item), status)| Change {
            rule: rule.into(),
            item: item.into(),
            status,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_inventory() {
        let rules = catalog();
        let ids: BTreeSet<_> = rules.iter().map(|r| r.id).collect();
        assert_eq!(ids.len(), 36);
        for (id, title) in SUPPORTED_OWASP_CATEGORIES {
            for n in 1..=6 {
                assert!(ids.contains(format!("{id}-{n:02}").as_str()));
            }
            assert!(
                rules
                    .iter()
                    .any(|rule| rule.category == format!("{id} {title}"))
            );
        }
        assert_eq!(rules.iter().filter(|r| r.implemented).count(), 5);
        assert!(
            catalog()
                .into_iter()
                .chain(extensions())
                .chain(imported_header_rules())
                .all(|rule| !is_excluded_rule(rule.id))
        );
        for (id, _) in EXCLUDED_OWASP_CATEGORIES {
            assert!(is_excluded_rule(id));
            assert!(is_excluded_rule(&format!("{id}:2025")));
            assert!(is_excluded_rule(&format!("{id}-01")));
        }
        assert!(is_excluded_rule("X03-01"));
        assert!(!is_excluded_rule("A030-custom"));
    }

    #[test]
    fn excluded_historical_finding_is_never_verified_fixed() {
        let observations = [Outcome::Finding, Outcome::Passed].map(|outcome| {
            [Observation {
                rule: "A08-04".into(),
                item: "archived-script".into(),
                outcome,
                observed: "Archived observation".into(),
            }]
        });
        let rounds = observations.each_ref().map(|observations| Round {
            project: "p",
            target: "t",
            policy: "historical",
            version: "1",
            observations,
        });
        assert_eq!(compare(&rounds)[0].status, ChangeStatus::OutOfScope);
    }

    #[test]
    fn forbidden_then_persistent_then_fixed() {
        let outcomes = [
            (Outcome::Finding, "HTTP"),
            (Outcome::Insufficient, "403"),
            (Outcome::Finding, "HTTP"),
            (Outcome::Passed, "HTTPS"),
        ];
        let evidence: Vec<_> = outcomes
            .into_iter()
            .map(|(outcome, msg)| {
                [Observation {
                    rule: "A04-02".into(),
                    item: "form/login".into(),
                    outcome,
                    observed: msg.into(),
                }]
            })
            .collect();
        let mut rounds = vec![];
        for (obs, status) in evidence.iter().zip([
            ChangeStatus::New,
            ChangeStatus::NotComparable,
            ChangeStatus::Persistent,
            ChangeStatus::VerifiedFixed,
        ]) {
            rounds.push(Round {
                project: "p",
                target: "t",
                policy: "p1",
                version: "1",
                observations: obs,
            });
            assert_eq!(compare(&rounds)[0].status, status);
        }
        rounds[3].policy = "changed";
        assert_eq!(compare(&rounds)[0].status, ChangeStatus::NotComparable);
        rounds[3].project = "other";
        assert!(compare(&rounds).is_empty());
    }
}
