use std::collections::HashMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetworkInterfaceType {
    UnmeteredWifi,
    MeteredCellular,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AppState {
    Foreground,
    Background,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyVerdict {
    Allow,
    Block(BlockReason),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlockReason {
    ScreenOffCutoff,
    BackgroundRestricted,
    IsolatedQuarantine,
    MeteredCellularRestricted,
    ExplicitDeny,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FirewallSnapshot {
    pub is_screen_on: bool,
    pub active_network: NetworkInterfaceType,
    pub block_screen_off_enabled: bool,
    pub isolated_apps: Vec<String>,
    pub wifi_only_apps: Vec<String>,
    pub temp_allowed_apps: Vec<(String, u64)>,
}

#[derive(Debug, Clone)]
pub struct FirewallPolicyEngine {
    is_screen_on: bool,
    active_network: NetworkInterfaceType,
    isolated_apps: HashMap<String, ()>,
    temp_allowed_apps: HashMap<String, u64>, // package -> expires_at_timestamp_secs
    wifi_only_apps: HashMap<String, ()>,
}

impl FirewallPolicyEngine {
    pub fn new() -> Self {
        Self {
            is_screen_on: true,
            active_network: NetworkInterfaceType::UnmeteredWifi,
            isolated_apps: HashMap::new(),
            temp_allowed_apps: HashMap::new(),
            wifi_only_apps: HashMap::new(),
        }
    }

    pub fn is_screen_on(&self) -> bool {
        self.is_screen_on
    }

    pub fn network_type(&self) -> NetworkInterfaceType {
        self.active_network
    }

    pub fn set_screen_state(&mut self, is_on: bool) {
        self.is_screen_on = is_on;
    }

    pub fn set_network_type(&mut self, net_type: NetworkInterfaceType) {
        self.active_network = net_type;
    }

    pub fn isolate_app(&mut self, package: String) {
        self.isolated_apps.insert(package, ());
    }

    pub fn unisolate_app(&mut self, package: &str) {
        self.isolated_apps.remove(package);
    }

    pub fn is_isolated(&self, package: &str) -> bool {
        self.isolated_apps.contains_key(package)
    }

    pub fn grant_temp_allow(&mut self, package: String, duration_secs: u64, current_time: u64) {
        self.temp_allowed_apps
            .insert(package, current_time.saturating_add(duration_secs));
    }

    pub fn revoke_temp_allow(&mut self, package: &str) -> bool {
        self.temp_allowed_apps.remove(package).is_some()
    }

    pub fn temp_allow_expiry(&self, package: &str) -> Option<u64> {
        self.temp_allowed_apps.get(package).copied()
    }

    pub fn prune_expired_temp_allows(&mut self, current_time: u64) {
        self.temp_allowed_apps
            .retain(|_, &mut expires_at| current_time <= expires_at);
    }

    pub fn set_wifi_only(&mut self, package: String) {
        self.wifi_only_apps.insert(package, ());
    }

    pub fn remove_wifi_only(&mut self, package: &str) -> bool {
        self.wifi_only_apps.remove(package).is_some()
    }

    pub fn is_wifi_only(&self, package: &str) -> bool {
        self.wifi_only_apps.contains_key(package)
    }

    pub fn isolated_apps(&self) -> Vec<String> {
        let mut apps: Vec<String> = self.isolated_apps.keys().cloned().collect();
        apps.sort();
        apps
    }

    pub fn wifi_only_apps(&self) -> Vec<String> {
        let mut apps: Vec<String> = self.wifi_only_apps.keys().cloned().collect();
        apps.sort();
        apps
    }

    pub fn temp_allowed_apps(&self) -> Vec<(String, u64)> {
        let mut apps: Vec<(String, u64)> = self
            .temp_allowed_apps
            .iter()
            .map(|(pkg, &exp)| (pkg.clone(), exp))
            .collect();
        apps.sort_by(|a, b| a.0.cmp(&b.0));
        apps
    }

    pub fn snapshot(&self, block_screen_off_enabled: bool, now_unix: u64) -> FirewallSnapshot {
        let mut temp_allowed_apps: Vec<(String, u64)> = self
            .temp_allowed_apps
            .iter()
            .filter_map(|(pkg, &exp)| {
                if exp >= now_unix {
                    Some((pkg.clone(), exp))
                } else {
                    None
                }
            })
            .collect();
        temp_allowed_apps.sort_by(|a, b| a.0.cmp(&b.0));

        FirewallSnapshot {
            is_screen_on: self.is_screen_on,
            active_network: self.active_network,
            block_screen_off_enabled,
            isolated_apps: self.isolated_apps(),
            wifi_only_apps: self.wifi_only_apps(),
            temp_allowed_apps,
        }
    }

    pub fn evaluate(
        &self,
        package: &str,
        app_state: AppState,
        current_time: u64,
        block_screen_off_enabled: bool,
    ) -> PolicyVerdict {
        // 1. Quarantined apps can never communicate under any circumstances
        if self.isolated_apps.contains_key(package) {
            return PolicyVerdict::Block(BlockReason::IsolatedQuarantine);
        }

        // 2. Temp-allow bypasses contextual restrictions if not expired
        if let Some(&expires_at) = self.temp_allowed_apps.get(package) {
            if current_time <= expires_at {
                return PolicyVerdict::Allow;
            }
        }

        // 3. Screen-off cutoff for background apps
        if block_screen_off_enabled && !self.is_screen_on && app_state == AppState::Background {
            return PolicyVerdict::Block(BlockReason::ScreenOffCutoff);
        }

        // 4. Cellular restriction
        if self.active_network == NetworkInterfaceType::MeteredCellular
            && self.wifi_only_apps.contains_key(package)
        {
            return PolicyVerdict::Block(BlockReason::MeteredCellularRestricted);
        }

        PolicyVerdict::Allow
    }
}

impl Default for FirewallPolicyEngine {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_firewall_context_evaluations() {
        let mut fw = FirewallPolicyEngine::new();
        let now = 1000u64;

        // Baseline: app in background with screen on -> allowed
        assert_eq!(
            fw.evaluate("com.example.app", AppState::Background, now, true),
            PolicyVerdict::Allow
        );

        // Screen turned off -> background app blocked
        fw.set_screen_state(false);
        assert_eq!(
            fw.evaluate("com.example.app", AppState::Background, now, true),
            PolicyVerdict::Block(BlockReason::ScreenOffCutoff)
        );

        // Foreground app is NOT blocked by screen off rule (e.g. music player with active foreground notification)
        assert_eq!(
            fw.evaluate("com.example.app", AppState::Foreground, now, true),
            PolicyVerdict::Allow
        );

        // Temp allow overrides screen-off cutoff
        fw.grant_temp_allow("com.example.app".into(), 60, now);
        assert_eq!(
            fw.evaluate("com.example.app", AppState::Background, now + 30, true),
            PolicyVerdict::Allow
        );
        // After expiry, cutoff is re-applied
        assert_eq!(
            fw.evaluate("com.example.app", AppState::Background, now + 65, true),
            PolicyVerdict::Block(BlockReason::ScreenOffCutoff)
        );

        // Quarantine test
        fw.isolate_app("com.malware.test".into());
        assert_eq!(
            fw.evaluate("com.malware.test", AppState::Foreground, now, false),
            PolicyVerdict::Block(BlockReason::IsolatedQuarantine)
        );
    }

    #[test]
    fn test_firewall_wifi_only_removal_saturating_temp_allow_and_snapshot() {
        let mut fw = FirewallPolicyEngine::new();
        let now = 5_000u64;
        assert!(fw.is_screen_on());
        assert_eq!(fw.network_type(), NetworkInterfaceType::UnmeteredWifi);

        fw.set_network_type(NetworkInterfaceType::MeteredCellular);
        fw.set_wifi_only("com.video.app".into());
        assert!(fw.is_wifi_only("com.video.app"));
        assert_eq!(
            fw.evaluate("com.video.app", AppState::Foreground, now, true),
            PolicyVerdict::Block(BlockReason::MeteredCellularRestricted)
        );

        assert!(fw.remove_wifi_only("com.video.app"));
        assert!(!fw.remove_wifi_only("com.video.app"));
        assert!(!fw.is_wifi_only("com.video.app"));
        assert_eq!(
            fw.evaluate("com.video.app", AppState::Foreground, now, true),
            PolicyVerdict::Allow
        );

        // Saturating temp allow
        fw.set_screen_state(false);
        fw.grant_temp_allow("com.max.app".into(), u64::MAX, now);
        assert_eq!(fw.temp_allow_expiry("com.max.app"), Some(u64::MAX));
        assert_eq!(
            fw.evaluate("com.max.app", AppState::Background, u64::MAX, true),
            PolicyVerdict::Allow
        );

        // Expired + active temp allow in snapshot & prune
        fw.grant_temp_allow("com.expired.app".into(), 10, now);
        fw.isolate_app("com.bad.app".into());
        fw.set_wifi_only("com.sync.app".into());

        let snap = fw.snapshot(true, now + 20);
        assert_eq!(snap.isolated_apps, vec!["com.bad.app".to_string()]);
        assert_eq!(snap.wifi_only_apps, vec!["com.sync.app".to_string()]);
        assert_eq!(
            snap.temp_allowed_apps,
            vec![("com.max.app".to_string(), u64::MAX)]
        );

        fw.prune_expired_temp_allows(now + 20);
        assert!(fw.temp_allow_expiry("com.expired.app").is_none());
        assert!(fw.revoke_temp_allow("com.max.app"));
        assert!(fw.temp_allowed_apps().is_empty());
    }
}
