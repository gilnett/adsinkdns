use std::sync::Arc;

use tokio::sync::mpsc::Receiver;

use crate::api::dto::{
    AppFirewallRuleDto, BridgeError, ConfigSyncExportDto, ConfigSyncInspectDto, DashboardStateDto,
    DiagnosticResultDto, DnsLookupResultDto, EngineStateDto, LanPeerDto, LanSyncResultDto,
    NetworkInterfaceType, NetworkLogEventDto, PairingSessionDto, PeerDto, PeerMessageDto,
    QrPayloadDto, ThemeModePreference, TransferManifestDto, TransferProgressDto,
};
use crate::internal_helpers::{
    add_custom_filter_or_rule_inner, add_dns_allow_rule_inner, add_dns_block_rule_inner,
    approve_admin_elevation_2fa_inner, assert_app_allowed_inner,
    complete_admin_elevation_2fa_inner, config_sync_apply_inner, config_sync_export_inner,
    config_sync_inspect_inner, confirm_sas_inner, connect_peer_manual_inner,
    create_admin_elevation_request_inner, create_qr_payload_inner, decode_qr_image_bytes_inner,
    decode_qr_rgba_inner, dns_lookup_test_inner, get_dashboard_state_inner,
    get_theme_preference_inner, grant_temp_allow_inner, import_qr_payload_inner, init_engine_inner,
    init_engine_inner_with_options, inject_simulated_chunk_corruption_inner, isolate_app_inner,
    join_as_managed_user_inner, list_app_firewall_rules_inner, list_dns_allow_rules_inner,
    list_dns_block_rules_inner, list_lan_peers_inner, list_trusted_peers_inner, lock_admin_inner,
    pack_air_gapped_capsule_inner, pause_protection_millis_inner, pause_transfer_inner,
    prepare_transfer_manifest_inner, remove_custom_filter_or_rule_inner,
    remove_dns_allow_rule_inner, remove_dns_block_rule_inner, remove_trusted_peer_inner,
    respond_transfer_inner, resume_protection_inner, resume_transfer_inner,
    revoke_temp_allow_inner, send_config_to_lan_peer_inner, send_ephemeral_message_inner,
    send_file_inner, set_admin_remember_unlock_inner, set_android_notifications_enabled_inner,
    set_auto_sync_enabled_inner, set_device_name_inner, set_device_role_inner,
    set_extended_safesearch_enabled_inner, set_kill_switch_inner, set_lan_sync_enabled_inner,
    set_launch_at_startup_inner, set_network_type_inner, set_onboarding_completed_inner,
    set_open_in_background_inner, set_safesearch_enabled_inner, set_screen_off_cutoff_inner,
    set_screen_state_inner, set_theme_preference_inner, set_wifi_only_inner,
    setup_admin_account_inner, shutdown_inner, start_protection_inner, stop_protection_inner,
    submit_manual_sas_inner, subscribe_engine_state_inner, subscribe_network_logs_inner,
    subscribe_peer_messages_inner, subscribe_transfer_progress_inner, sync_if_needed_inner,
    test_dns_and_firewall_inner, toggle_custom_filter_or_rule_inner, toggle_filter_list_inner,
    unisolate_app_inner, unlock_admin_inner, unpack_air_gapped_capsule_inner, EngineInner,
};

#[derive(Clone)]
pub struct AdSinkDnsEngine {
    pub(crate) inner: Arc<EngineInner>,
}

impl std::fmt::Debug for AdSinkDnsEngine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AdSinkDnsEngine")
            .field("dev_id", &self.inner.dev_id_str())
            .field("device_name", &self.inner.device_name_str())
            .field("dns_port", &self.inner.dns_port)
            .field("p2p_port", &self.inner.p2p_port)
            .finish()
    }
}

impl AdSinkDnsEngine {
    pub async fn init(
        data_dir: String,
        device_name: String,
        dns_port: u16,
    ) -> Result<AdSinkDnsEngine, BridgeError> {
        let inner = init_engine_inner(data_dir, device_name, dns_port).await?;
        Ok(Self { inner })
    }

    pub async fn init_dns_only(
        data_dir: String,
        device_name: String,
        dns_port: u16,
    ) -> Result<AdSinkDnsEngine, BridgeError> {
        let inner = init_engine_inner_with_options(data_dir, device_name, dns_port, false).await?;
        Ok(Self { inner })
    }

    pub async fn start_protection(&self) -> Result<EngineStateDto, BridgeError> {
        start_protection_inner(&self.inner).await
    }

    pub async fn stop_protection(&self) -> Result<EngineStateDto, BridgeError> {
        stop_protection_inner(&self.inner).await
    }

    pub async fn pause_protection(&self, minutes: u32) -> Result<EngineStateDto, BridgeError> {
        let millis = u64::from(minutes).saturating_mul(60_000);
        pause_protection_millis_inner(&self.inner, millis).await
    }

    pub async fn pause_protection_for_millis(
        &self,
        millis: u64,
    ) -> Result<EngineStateDto, BridgeError> {
        pause_protection_millis_inner(&self.inner, millis).await
    }

    pub async fn resume_protection(&self) -> Result<EngineStateDto, BridgeError> {
        resume_protection_inner(&self.inner).await
    }

    pub async fn get_status(&self) -> EngineStateDto {
        self.inner.snapshot_state()
    }

    pub async fn shutdown(&self) -> Result<(), BridgeError> {
        shutdown_inner(&self.inner).await
    }

    pub async fn create_qr_payload(&self) -> Result<QrPayloadDto, BridgeError> {
        create_qr_payload_inner(&self.inner)
    }

    pub async fn import_qr_payload(
        &self,
        raw_json: String,
    ) -> Result<PairingSessionDto, BridgeError> {
        import_qr_payload_inner(&self.inner, raw_json)
    }

    pub async fn decode_qr_image_bytes(&self, bytes: Vec<u8>) -> Result<String, BridgeError> {
        decode_qr_image_bytes_inner(&self.inner, bytes).await
    }

    pub async fn decode_qr_rgba(
        &self,
        width: u32,
        height: u32,
        rgba: Vec<u8>,
    ) -> Result<String, BridgeError> {
        decode_qr_rgba_inner(&self.inner, width, height, rgba).await
    }

    pub async fn pack_air_gapped_capsule(
        &self,
        capsule_type: String,
        data: Vec<u8>,
        shared_key_hex: String,
    ) -> Result<String, BridgeError> {
        pack_air_gapped_capsule_inner(&self.inner, capsule_type, data, shared_key_hex)
    }

    pub async fn unpack_air_gapped_capsule(
        &self,
        capsule_json: String,
        shared_key_hex: String,
    ) -> Result<Vec<u8>, BridgeError> {
        unpack_air_gapped_capsule_inner(&self.inner, capsule_json, shared_key_hex)
    }

    pub async fn connect_peer_manual(
        &self,
        ip: String,
        port: u16,
    ) -> Result<PairingSessionDto, BridgeError> {
        connect_peer_manual_inner(&self.inner, ip, port).await
    }

    pub async fn submit_manual_sas(
        &self,
        session_id: String,
        code: String,
    ) -> Result<PeerDto, BridgeError> {
        submit_manual_sas_inner(&self.inner, session_id, code)
    }

    pub async fn confirm_sas(
        &self,
        session_id: String,
        matched: bool,
    ) -> Result<PeerDto, BridgeError> {
        confirm_sas_inner(&self.inner, session_id, matched)
    }

    pub async fn list_trusted_peers(&self) -> Result<Vec<PeerDto>, BridgeError> {
        list_trusted_peers_inner(&self.inner)
    }

    pub async fn remove_trusted_peer(&self, dev_id: String) -> Result<bool, BridgeError> {
        remove_trusted_peer_inner(&self.inner, dev_id)
    }

    pub async fn prepare_transfer_manifest(
        &self,
        file_path: String,
    ) -> Result<TransferManifestDto, BridgeError> {
        prepare_transfer_manifest_inner(&self.inner, file_path).await
    }

    pub async fn send_file(
        &self,
        peer_id: String,
        file_path: String,
    ) -> Result<String, BridgeError> {
        send_file_inner(&self.inner, peer_id, file_path).await
    }

    pub async fn respond_transfer(
        &self,
        transfer_id: String,
        accept: bool,
        save_dir: String,
    ) -> Result<(), BridgeError> {
        respond_transfer_inner(&self.inner, transfer_id, accept, save_dir).await
    }

    pub async fn pause_transfer(
        &self,
        transfer_id: String,
    ) -> Result<TransferProgressDto, BridgeError> {
        pause_transfer_inner(&self.inner, transfer_id)
    }

    pub async fn resume_transfer(
        &self,
        transfer_id: String,
    ) -> Result<TransferProgressDto, BridgeError> {
        resume_transfer_inner(&self.inner, transfer_id).await
    }

    pub async fn inject_simulated_chunk_corruption_for_test(
        &self,
        transfer_id: String,
        chunk_index: u32,
    ) -> Result<(), BridgeError> {
        inject_simulated_chunk_corruption_inner(&self.inner, transfer_id, chunk_index).await
    }

    pub async fn send_ephemeral_message(
        &self,
        peer_id: String,
        text: String,
        ttl_secs: u64,
    ) -> Result<PeerMessageDto, BridgeError> {
        send_ephemeral_message_inner(&self.inner, peer_id, text, ttl_secs)
    }

    pub async fn add_dns_block_rule(&self, domain: String) -> Result<(), BridgeError> {
        add_dns_block_rule_inner(&self.inner, domain)
    }

    pub async fn add_dns_allow_rule(&self, domain: String) -> Result<(), BridgeError> {
        add_dns_allow_rule_inner(&self.inner, domain)
    }

    pub async fn remove_dns_block_rule(&self, domain: String) -> Result<bool, BridgeError> {
        remove_dns_block_rule_inner(&self.inner, domain)
    }

    pub async fn remove_dns_allow_rule(&self, domain: String) -> Result<bool, BridgeError> {
        remove_dns_allow_rule_inner(&self.inner, domain)
    }

    pub async fn list_dns_block_rules(&self) -> Result<Vec<String>, BridgeError> {
        list_dns_block_rules_inner(&self.inner)
    }

    pub async fn list_dns_allow_rules(&self) -> Result<Vec<String>, BridgeError> {
        list_dns_allow_rules_inner(&self.inner)
    }

    pub async fn test_dns_and_firewall(
        &self,
        domain: String,
        dest_ip: String,
        app_id: String,
        foreground: bool,
    ) -> Result<DiagnosticResultDto, BridgeError> {
        test_dns_and_firewall_inner(&self.inner, domain, dest_ip, app_id, foreground)
    }

    pub async fn isolate_app(&self, app_id: String) -> Result<(), BridgeError> {
        isolate_app_inner(&self.inner, app_id)
    }

    pub async fn unisolate_app(&self, app_id: String) -> Result<(), BridgeError> {
        unisolate_app_inner(&self.inner, app_id)
    }

    pub async fn set_wifi_only(&self, app_id: String, enabled: bool) -> Result<(), BridgeError> {
        set_wifi_only_inner(&self.inner, app_id, enabled)
    }

    pub async fn grant_temp_allow(
        &self,
        app_id: String,
        duration_secs: u64,
    ) -> Result<(), BridgeError> {
        grant_temp_allow_inner(&self.inner, app_id, duration_secs)
    }

    pub async fn revoke_temp_allow(&self, app_id: String) -> Result<bool, BridgeError> {
        revoke_temp_allow_inner(&self.inner, app_id)
    }

    pub async fn set_screen_off_cutoff(
        &self,
        enabled: bool,
    ) -> Result<EngineStateDto, BridgeError> {
        set_screen_off_cutoff_inner(&self.inner, enabled)
    }

    pub async fn set_kill_switch(&self, armed: bool) -> Result<EngineStateDto, BridgeError> {
        set_kill_switch_inner(&self.inner, armed)
    }

    pub async fn set_screen_state(&self, is_on: bool) -> Result<(), BridgeError> {
        set_screen_state_inner(&self.inner, is_on)
    }

    pub async fn set_network_type(
        &self,
        net_type: NetworkInterfaceType,
    ) -> Result<(), BridgeError> {
        set_network_type_inner(&self.inner, net_type)
    }

    pub async fn assert_app_allowed(
        &self,
        app_id: String,
        foreground: bool,
    ) -> Result<(), BridgeError> {
        assert_app_allowed_inner(&self.inner, app_id, foreground)
    }

    pub async fn list_app_firewall_rules(&self) -> Result<Vec<AppFirewallRuleDto>, BridgeError> {
        list_app_firewall_rules_inner(&self.inner)
    }

    pub async fn get_theme_preference(&self) -> Result<ThemeModePreference, BridgeError> {
        get_theme_preference_inner(&self.inner)
    }

    pub async fn set_theme_preference(
        &self,
        theme: ThemeModePreference,
    ) -> Result<(), BridgeError> {
        set_theme_preference_inner(&self.inner, theme)
    }

    pub async fn subscribe_engine_state_channel(
        &self,
    ) -> Result<Receiver<EngineStateDto>, BridgeError> {
        subscribe_engine_state_inner(&self.inner)
    }

    pub async fn subscribe_network_logs_channel(
        &self,
    ) -> Result<Receiver<NetworkLogEventDto>, BridgeError> {
        subscribe_network_logs_inner(&self.inner)
    }

    pub async fn subscribe_transfer_progress_channel(
        &self,
    ) -> Result<Receiver<TransferProgressDto>, BridgeError> {
        subscribe_transfer_progress_inner(&self.inner)
    }

    pub async fn subscribe_peer_messages_channel(
        &self,
    ) -> Result<Receiver<PeerMessageDto>, BridgeError> {
        subscribe_peer_messages_inner(&self.inner)
    }

    pub async fn get_dashboard_state(&self) -> Result<DashboardStateDto, BridgeError> {
        get_dashboard_state_inner(&self.inner)
    }

    pub async fn toggle_filter_list(
        &self,
        id: u16,
        enabled: bool,
    ) -> Result<DashboardStateDto, BridgeError> {
        toggle_filter_list_inner(&self.inner, id, enabled)
    }

    pub async fn add_custom_filter_or_rule(
        &self,
        input: String,
    ) -> Result<DashboardStateDto, BridgeError> {
        add_custom_filter_or_rule_inner(&self.inner, input)
    }

    pub async fn toggle_custom_filter_or_rule(
        &self,
        target: String,
        enabled: bool,
    ) -> Result<DashboardStateDto, BridgeError> {
        toggle_custom_filter_or_rule_inner(&self.inner, target, enabled)
    }

    pub async fn remove_custom_filter_or_rule(
        &self,
        target: String,
    ) -> Result<DashboardStateDto, BridgeError> {
        remove_custom_filter_or_rule_inner(&self.inner, target)
    }

    pub async fn set_lan_sync_enabled(
        &self,
        enabled: bool,
    ) -> Result<DashboardStateDto, BridgeError> {
        set_lan_sync_enabled_inner(&self.inner, enabled)
    }

    pub async fn set_safesearch_enabled(
        &self,
        enabled: bool,
    ) -> Result<DashboardStateDto, BridgeError> {
        set_safesearch_enabled_inner(&self.inner, enabled)
    }

    pub async fn dns_lookup_test(
        &self,
        domain: String,
        qtype: Option<String>,
    ) -> Result<DnsLookupResultDto, BridgeError> {
        dns_lookup_test_inner(&self.inner, domain, qtype)
    }

    pub async fn config_sync_export(
        &self,
        include_settings: bool,
    ) -> Result<ConfigSyncExportDto, BridgeError> {
        config_sync_export_inner(&self.inner, include_settings)
    }

    pub async fn config_sync_inspect(
        &self,
        raw_payload: String,
    ) -> Result<ConfigSyncInspectDto, BridgeError> {
        config_sync_inspect_inner(&self.inner, raw_payload)
    }

    pub async fn config_sync_apply(
        &self,
        raw_payload: String,
        mode: String,
    ) -> Result<DashboardStateDto, BridgeError> {
        config_sync_apply_inner(&self.inner, raw_payload, mode)
    }

    pub async fn list_lan_peers(&self) -> Result<Vec<LanPeerDto>, BridgeError> {
        list_lan_peers_inner(&self.inner)
    }

    pub async fn wait_lan_peers_changed(
        &self,
        timeout_ms: u64,
    ) -> Result<(bool, Vec<LanPeerDto>), BridgeError> {
        crate::internal_helpers::wait_lan_peers_changed_inner(&self.inner, timeout_ms).await
    }

    pub async fn reset_app_state(&self) -> Result<DashboardStateDto, BridgeError> {
        crate::internal_helpers::reset_app_state_inner(&self.inner)
    }

    pub async fn revoke_lan_peer(
        &self,
        peer_dev_id: String,
    ) -> Result<Vec<LanPeerDto>, BridgeError> {
        crate::internal_helpers::revoke_lan_peer_inner(&self.inner, peer_dev_id)
    }

    pub async fn clear_revoked_lan_peers(&self) -> Result<Vec<LanPeerDto>, BridgeError> {
        crate::internal_helpers::clear_revoked_lan_peers_inner(&self.inner)
    }

    pub async fn send_config_to_lan_peer(
        &self,
        peer_ip: String,
        peer_port: u16,
        peer_name: String,
        peer_id: String,
    ) -> Result<LanSyncResultDto, BridgeError> {
        send_config_to_lan_peer_inner(&self.inner, peer_ip, peer_port, peer_name, peer_id)
    }

    pub async fn sync_if_needed(&self) -> Result<Option<LanSyncResultDto>, BridgeError> {
        sync_if_needed_inner(&self.inner)
    }

    pub async fn set_auto_sync_enabled(
        &self,
        enabled: bool,
    ) -> Result<DashboardStateDto, BridgeError> {
        set_auto_sync_enabled_inner(&self.inner, enabled)
    }

    pub async fn set_open_in_background(
        &self,
        enabled: bool,
    ) -> Result<DashboardStateDto, BridgeError> {
        set_open_in_background_inner(&self.inner, enabled)
    }

    pub async fn set_launch_at_startup(
        &self,
        enabled: bool,
    ) -> Result<DashboardStateDto, BridgeError> {
        set_launch_at_startup_inner(&self.inner, enabled)
    }

    pub async fn set_android_notifications_enabled(
        &self,
        enabled: bool,
    ) -> Result<DashboardStateDto, BridgeError> {
        set_android_notifications_enabled_inner(&self.inner, enabled)
    }

    pub async fn set_device_role(&self, role: String) -> Result<DashboardStateDto, BridgeError> {
        set_device_role_inner(&self.inner, role)
    }

    pub async fn set_onboarding_completed(
        &self,
        completed: bool,
    ) -> Result<DashboardStateDto, BridgeError> {
        set_onboarding_completed_inner(&self.inner, completed)
    }

    pub async fn set_device_name(&self, name: String) -> Result<DashboardStateDto, BridgeError> {
        set_device_name_inner(&self.inner, name)
    }

    pub async fn set_extended_safesearch_enabled(
        &self,
        enabled: bool,
    ) -> Result<DashboardStateDto, BridgeError> {
        set_extended_safesearch_enabled_inner(&self.inner, enabled)
    }

    pub async fn setup_admin_account(
        &self,
        pseudo: String,
        email: String,
        password: String,
        remember_unlock: bool,
    ) -> Result<DashboardStateDto, BridgeError> {
        setup_admin_account_inner(&self.inner, pseudo, email, password, remember_unlock)
    }

    pub async fn unlock_admin(&self, password: String) -> Result<DashboardStateDto, BridgeError> {
        unlock_admin_inner(&self.inner, password)
    }

    pub async fn lock_admin(&self) -> Result<DashboardStateDto, BridgeError> {
        lock_admin_inner(&self.inner)
    }

    pub async fn set_admin_remember_unlock(
        &self,
        enabled: bool,
        password: String,
    ) -> Result<DashboardStateDto, BridgeError> {
        set_admin_remember_unlock_inner(&self.inner, enabled, password)
    }

    pub async fn join_as_managed_user(
        &self,
        admin_pubkey_hex: String,
    ) -> Result<DashboardStateDto, BridgeError> {
        join_as_managed_user_inner(&self.inner, admin_pubkey_hex)
    }

    pub async fn create_admin_elevation_request(
        &self,
        email: String,
        password: String,
    ) -> Result<String, BridgeError> {
        create_admin_elevation_request_inner(&self.inner, email, password)
    }

    pub async fn approve_admin_elevation_2fa(
        &self,
        request_json: String,
        password: String,
    ) -> Result<String, BridgeError> {
        approve_admin_elevation_2fa_inner(&self.inner, request_json, password)
    }

    pub async fn complete_admin_elevation_2fa(
        &self,
        approval_json: String,
        ephemeral_sk_hex: String,
        email: String,
        password: String,
        code_2fa: String,
    ) -> Result<DashboardStateDto, BridgeError> {
        complete_admin_elevation_2fa_inner(
            &self.inner,
            approval_json,
            ephemeral_sk_hex,
            email,
            password,
            code_2fa,
        )
    }
}
