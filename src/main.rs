use anyhow::{Context, Result};
use chrono::DateTime;
use clap::Parser;
use serde::{Deserialize, Serialize};
use std::{collections::{HashMap, HashSet}, fs::File, io::{BufRead, BufReader}, path::PathBuf};

#[derive(Parser, Debug)]
#[command(name = "aegisbank", version, about = "Defensive banking telemetry correlation and risk triage")]
struct Args {
    /// JSON Lines telemetry file
    input: PathBuf,
    /// Emit machine-readable JSON
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Deserialize, Clone)]
#[serde(default)]
struct Event {
    timestamp: String,
    event_type: String,
    account_id: String,
    actor_id: String,
    ip: String,
    device_id: String,
    amount: f64,
    beneficiary_id: String,
    records: u64,
}
impl Default for Event {
    fn default() -> Self {
        Self { timestamp:String::new(), event_type:String::new(), account_id:String::new(),
            actor_id:String::new(), ip:String::new(), device_id:String::new(), amount:0.0,
            beneficiary_id:String::new(), records:0 }
    }
}

#[derive(Debug, Serialize)]
struct Alert {
    severity: String,
    score: u8,
    rule: String,
    account_id: String,
    evidence: String,
    event_indexes: Vec<usize>,
}

#[derive(Debug, Serialize)]
struct Report {
    events_processed: usize,
    accounts_observed: usize,
    alerts: Vec<Alert>,
    notes: Vec<String>,
}

fn main() -> Result<()> {
    let args = Args::parse();
    let file = File::open(&args.input).with_context(|| format!("cannot open {}", args.input.display()))?;
    let mut events = Vec::new();
    for (line_no, line) in BufReader::new(file).lines().enumerate() {
        let line = line.with_context(|| format!("cannot read line {}", line_no + 1))?;
        if line.trim().is_empty() { continue; }
        let event: Event = serde_json::from_str(&line)
            .with_context(|| format!("invalid JSON event on line {}", line_no + 1))?;
        events.push(event);
    }
    let report = analyze(&events);
    if args.json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!("AegisBank | Defensive Threat Triage");
        println!("Events: {} | Accounts: {} | Alerts: {}", report.events_processed,
            report.accounts_observed, report.alerts.len());
        for alert in &report.alerts {
            println!("\n[{}] score={} rule={} account={}", alert.severity, alert.score, alert.rule, alert.account_id);
            println!("  {}", alert.evidence);
            println!("  Event indexes: {:?}", alert.event_indexes);
        }
        if report.alerts.is_empty() { println!("\nNo configured detection rules triggered."); }
        for note in &report.notes { println!("NOTE: {note}"); }
    }
    Ok(())
}

fn analyze(events: &[Event]) -> Report {
    let mut failed_by_account: HashMap<String, Vec<usize>> = HashMap::new();
    let mut failed_by_ip: HashMap<String, Vec<usize>> = HashMap::new();
    let mut reset_accounts: HashMap<String, usize> = HashMap::new();
    let mut enrolled_devices: HashMap<String, Vec<(usize, String)>> = HashMap::new();
    let mut payments: HashMap<String, Vec<(usize, f64, String)>> = HashMap::new();
    let mut timed_payments: HashMap<String, Vec<(usize, i64, f64, String)>> = HashMap::new();
    let mut beneficiary_senders: HashMap<String, HashSet<String>> = HashMap::new();
    let mut alerts = Vec::new();
    let mut accounts = HashSet::new();

    for (i, e) in events.iter().enumerate() {
        if !e.account_id.is_empty() { accounts.insert(e.account_id.clone()); }
        match e.event_type.to_lowercase().as_str() {
            "login_failed" | "auth_failure" => {
                if !e.account_id.is_empty() { failed_by_account.entry(e.account_id.clone()).or_default().push(i); }
                if !e.ip.is_empty() { failed_by_ip.entry(e.ip.clone()).or_default().push(i); }
            }
            "password_reset" => { if !e.account_id.is_empty() { reset_accounts.insert(e.account_id.clone(), i); } }
            "device_enrolled" | "new_device" => {
                if !e.account_id.is_empty() { enrolled_devices.entry(e.account_id.clone()).or_default().push((i, e.device_id.clone())); }
            }
            "payment" | "transfer" => {
                if !e.account_id.is_empty() {
                    payments.entry(e.account_id.clone()).or_default().push((i, e.amount, e.beneficiary_id.clone()));
                    if let Some(ts) = parse_timestamp(&e.timestamp) {
                        timed_payments.entry(e.account_id.clone()).or_default().push((i, ts, e.amount, e.beneficiary_id.clone()));
                    }
                }
                if !e.beneficiary_id.is_empty() && !e.account_id.is_empty() {
                    beneficiary_senders.entry(e.beneficiary_id.clone()).or_default().insert(e.account_id.clone());
                }
                if e.amount >= 10_000.0 {
                    alerts.push(alert("HIGH", 75, "high_value_transfer", &e.account_id,
                        format!("Transfer amount {:.2} exceeds configured 10,000 threshold.", e.amount), vec![i]));
                }
            }
            "data_export" | "bulk_export" => {
                if e.records >= 1_000 {
                    alerts.push(alert("HIGH", 80, "bulk_data_export", &e.account_id,
                        format!("Export event contains {} records.", e.records), vec![i]));
                }
            }
            "malware_alert" | "endpoint_detection" => {
                alerts.push(alert("HIGH", 85, "endpoint_threat_indicator", &e.account_id,
                    format!("Endpoint telemetry reported {}.", e.actor_id), vec![i]));
            }
            _ => {}
        }
    }

    for (account, indexes) in &failed_by_account {
        if indexes.len() >= 5 {
            alerts.push(alert("HIGH", 78, "account_credential_stuffing", account,
                format!("{} failed authentication events observed for this account.", indexes.len()), indexes.clone()));
        }
    }
    for (ip, indexes) in &failed_by_ip {
        if indexes.len() >= 8 {
            alerts.push(alert("MEDIUM", 65, "ip_authentication_spray", "multiple",
                format!("{} failed authentication events originated from IP {}.", indexes.len(), ip), indexes.clone()));
        }
    }
    for (account, reset_idx) in &reset_accounts {
        if let Some(devices) = enrolled_devices.get(account) {
            for (device_idx, device) in devices {
                if device_idx > reset_idx {
                    let mut evidence = vec![*reset_idx, *device_idx];
                    if let Some(txns) = payments.get(account) {
                        if let Some((payment_idx, amount, beneficiary)) = txns.iter().find(|(idx, _, _)| idx > device_idx) {
                            evidence.push(*payment_idx);
                            alerts.push(alert("CRITICAL", 95, "account_takeover_sequence", account,
                                format!("Password reset followed by device enrollment ({}) and payment {:.2} to {}.",
                                    device, amount, beneficiary), evidence));
                            continue;
                        }
                    }
                    alerts.push(alert("HIGH", 82, "reset_then_new_device", account,
                        format!("Password reset followed by enrollment of device {}.", device), evidence));
                }
            }
        }
    }
    // Detect rapid transfer bursts using parsed RFC3339 timestamps, not input order.
    for (account, txns) in &mut timed_payments {
        txns.sort_by_key(|entry| entry.1);
        let mut left = 0usize;
        let mut total = 0.0f64;
        for right in 0..txns.len() {
            total += txns[right].2;
            while txns[right].1 - txns[left].1 > 600 {
                total -= txns[left].2;
                left += 1;
            }
            let count = right - left + 1;
            if count >= 3 && total >= 5_000.0 {
                let indexes = txns[left..=right].iter().map(|x| x.0).collect();
                alerts.push(alert("HIGH", 84, "rapid_transfer_burst", account,
                    format!("{} transfers totaling {:.2} occurred within a 10-minute window.", count, total), indexes));
                break;
            }
        }
    }

    for (beneficiary, senders) in &beneficiary_senders {
        if senders.len() >= 3 {
            alerts.push(alert("HIGH", 83, "shared_beneficiary_network", "multiple",
                format!("Beneficiary {} received transfers from {} distinct accounts; review for mule activity.",
                    beneficiary, senders.len()), Vec::new()));
        }
    }

    alerts.sort_by(|a, b| b.score.cmp(&a.score).then_with(|| a.rule.cmp(&b.rule)));
    Report {
        events_processed: events.len(), accounts_observed: accounts.len(), alerts,
        notes: vec![
            "Rules are illustrative and require tuning against institution-specific baselines.".into(),
            "Event indexes are zero-based positions among non-empty input records.".into(),
            "This tool performs offline triage only; it does not connect to or modify banking systems.".into(),
        ],
    }
}

fn parse_timestamp(value: &str) -> Option<i64> {
    DateTime::parse_from_rfc3339(value).ok().map(|dt| dt.timestamp())
}

fn alert(severity: &str, score: u8, rule: &str, account_id: &str, evidence: String, event_indexes: Vec<usize>) -> Alert {
    Alert { severity:severity.into(), score, rule:rule.into(), account_id:account_id.into(), evidence, event_indexes }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn flags_credential_stuffing_and_takeover_sequence() {
        let mut events = Vec::new();
        for _ in 0..5 {
            events.push(Event { event_type:"login_failed".into(), account_id:"acct-1".into(), ip:"203.0.113.8".into(), ..Event::default() });
        }
        events.push(Event { event_type:"password_reset".into(), account_id:"acct-1".into(), ..Event::default() });
        events.push(Event { event_type:"device_enrolled".into(), account_id:"acct-1".into(), device_id:"new-device".into(), ..Event::default() });
        events.push(Event { event_type:"payment".into(), account_id:"acct-1".into(), amount:1500.0, beneficiary_id:"payee-x".into(), ..Event::default() });
        let report = analyze(&events);
        assert!(report.alerts.iter().any(|a| a.rule == "account_credential_stuffing"));
        assert!(report.alerts.iter().any(|a| a.rule == "account_takeover_sequence"));
    }
    #[test]
    fn detects_shared_beneficiary_pattern() {
        let events: Vec<Event> = ["a","b","c"].iter().map(|id| Event {
            event_type:"transfer".into(), account_id:(*id).into(), beneficiary_id:"shared".into(), amount:20.0, ..Event::default()
        }).collect();
        assert!(analyze(&events).alerts.iter().any(|a| a.rule == "shared_beneficiary_network"));
    }
}
