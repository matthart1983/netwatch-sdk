use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::collectors::connections::ConnectionDetail;
use crate::collectors::disk::{DiskIo, DiskUsage};
use crate::collectors::network_intel::{Alert, DnsAnalytics};
use crate::collectors::process_bandwidth::ProcessBandwidth;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IngestRequest {
    pub agent_version: String,
    pub host: HostInfo,
    pub snapshots: Vec<Snapshot>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostInfo {
    pub host_id: Uuid,
    pub hostname: String,
    pub os: Option<String>,
    pub kernel: Option<String>,
    pub uptime_secs: Option<u64>,
    pub cpu_model: Option<String>,
    pub cpu_cores: Option<u32>,
    pub memory_total_bytes: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Snapshot {
    pub timestamp: Timestamp,
    pub interfaces: Vec<InterfaceMetric>,
    pub health: Option<HealthMetric>,
    pub connection_count: Option<u32>,
    pub system: Option<SystemMetric>,
    pub disk_usage: Option<Vec<DiskUsage>>,
    pub disk_io: Option<DiskIo>,
    pub tcp_time_wait: Option<u32>,
    pub tcp_close_wait: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub processes: Option<Vec<ProcessBandwidth>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connections: Option<Vec<ConnectionDetail>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alerts: Option<Vec<Alert>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns_analytics: Option<DnsAnalytics>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InterfaceMetric {
    pub name: String,
    pub is_up: bool,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub rx_bytes_delta: u64,
    pub tx_bytes_delta: u64,
    pub rx_packets: u64,
    pub tx_packets: u64,
    pub rx_errors: u64,
    pub tx_errors: u64,
    pub rx_drops: u64,
    pub tx_drops: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rx_rate: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tx_rate: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rx_history: Option<Vec<u64>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tx_history: Option<Vec<u64>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HealthMetric {
    pub gateway_ip: Option<String>,
    pub gateway_rtt_ms: Option<f64>,
    pub gateway_loss_pct: Option<f64>,
    pub dns_ip: Option<String>,
    pub dns_rtt_ms: Option<f64>,
    pub dns_loss_pct: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gateway_rtt_history: Option<Vec<Option<f64>>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns_rtt_history: Option<Vec<Option<f64>>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SystemMetric {
    pub cpu_usage_pct: Option<f64>,
    pub memory_total_bytes: Option<u64>,
    pub memory_used_bytes: Option<u64>,
    pub memory_available_bytes: Option<u64>,
    pub load_avg_1m: Option<f64>,
    pub load_avg_5m: Option<f64>,
    pub load_avg_15m: Option<f64>,
    pub swap_total_bytes: Option<u64>,
    pub swap_used_bytes: Option<u64>,
    pub cpu_per_core: Option<Vec<f64>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IngestResponse {
    pub accepted: u32,
    pub rejected: u32,
    pub host_id: Uuid,
    pub results: Vec<SnapshotResult>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SnapshotResult {
    pub index: usize,
    pub status: u16,
    pub message: String,
}

#[cfg(test)]
mod timestamp_wire_tests {
    use jiff::Timestamp;

    /// Timestamps moved from chrono to jiff in 0.5.0. Both write RFC 3339 in
    /// UTC with a `Z`, and serde goes through the same text as `Display` and
    /// `FromStr`, so what an older agent wrote must still parse and what this
    /// one writes must still be RFC 3339.
    #[test]
    fn timestamps_stay_rfc_3339_utc_and_read_what_chrono_wrote() {
        let t = Timestamp::from_second(1_700_000_000).unwrap();
        assert_eq!(t.to_string(), "2023-11-14T22:13:20Z");
        for written_by_chrono in [
            "2023-11-14T22:13:20Z",
            "2023-11-14T22:13:20.000000000Z",
            "2023-11-14T22:13:20+00:00",
        ] {
            assert_eq!(written_by_chrono.parse::<Timestamp>().unwrap(), t);
        }
        let nanos: Timestamp = "2023-11-14T22:13:20.123456789Z".parse().unwrap();
        assert_eq!(nanos.to_string(), "2023-11-14T22:13:20.123456789Z");
    }
}
