use super::*;

mod lan_gating_tests {
    use std::net::{IpAddr, Ipv4Addr};

    use super::settings_and_admin::filter_lan_peers;
    use super::*;
    use adsinkdns_core::net::DiscoveredPeer;

    fn sample_peer(id: &str, name: &str) -> DiscoveredPeer {
        DiscoveredPeer {
            dev_id: id.to_string(),
            dev_name: name.to_string(),
            ip: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 42)),
            port: 15354,
            pk_hex: "aa".repeat(32),
            last_seen_unix: 1000,
        }
    }

    #[test]
    fn test_lan_discovery_gated_by_onboarding_only() {
        let peers = vec![
            sample_peer("own-pc", "Own-PC"),
            sample_peer("wifi-phone", "Phone"),
        ];

        // Before onboarding is finished, ZERO peers may be surfaced
        let pre_onboarding = filter_lan_peers(peers.clone(), &[], "own-pc", false, 1005);
        assert!(pre_onboarding.is_empty());

        // After onboarding, Wi-Fi peers appear immediately (excluding own_dev_id) even with empty trusted_peers
        let post_onboarding = filter_lan_peers(peers, &[], "own-pc", true, 1005);
        assert_eq!(post_onboarding.len(), 1);
        assert_eq!(post_onboarding[0].dev_id, "wifi-phone");
    }

    #[test]
    fn test_end_to_end_qr_scan_then_admin_tcp_push() {
        let admin_dir = tempfile::tempdir().expect("admin tempdir");
        let user_dir = tempfile::tempdir().expect("user tempdir");

        let admin = global_runtime()
            .block_on(init_engine_inner(
                admin_dir.path().to_string_lossy().to_string(),
                "Admin-PC".to_string(),
                0,
            ))
            .expect("init admin");
        let user = global_runtime()
            .block_on(init_engine_inner(
                user_dir.path().to_string_lossy().to_string(),
                "User-Phone".to_string(),
                0,
            ))
            .expect("init user");

        *admin.device_role.write().unwrap() = "admin".to_string();
        admin.onboarding_completed.store(true, Ordering::Relaxed);
        admin.lan_sync_enabled.store(true, Ordering::Relaxed);

        *user.device_role.write().unwrap() = "user".to_string();
        user.onboarding_completed.store(true, Ordering::Relaxed);
        user.lan_sync_enabled.store(true, Ordering::Relaxed);

        let user_port = start_lan_sync_services(&user, 0).expect("start user lan tcp");
        let bound_user_port = user.lan_tcp_port.lock().unwrap().unwrap_or(user_port);
        assert!(bound_user_port > 0);

        // Before QR scan, Admin push to User must be rejected as unauthorized
        let unauthorized = send_config_to_lan_peer_inner(
            &admin,
            "127.0.0.1".to_string(),
            bound_user_port,
            "User-Phone".to_string(),
            user.dev_id_str(),
        );
        assert!(
            unauthorized.is_err(),
            "User must reject LAN push before scanning Admin QR code"
        );

        // User scans & applies Admin PS1 sync code
        let exported = config_sync_export_inner(&admin, true).expect("export admin PS1");
        let user_dash = config_sync_apply_inner(&user, exported.sync_code, "Replace".to_string())
            .expect("apply admin PS1");
        assert_eq!(user_dash.last_sync_peer_name.as_deref(), Some("Admin-PC"));

        // Admin adds a rule and pushes live over TCP to User -> must succeed with OK:<hash>
        admin
            .dns_filter
            .write()
            .unwrap()
            .add_custom_domain("verified-admin-push.example")
            .expect("add custom domain");

        let push_res = send_config_to_lan_peer_inner(
            &admin,
            "127.0.0.1".to_string(),
            bound_user_port,
            "User-Phone".to_string(),
            user.dev_id_str(),
        )
        .expect("admin TCP push after QR scan must succeed");
        assert!(push_res.success);

        let user_dns = user.dns_filter.read().unwrap();
        assert!(
            user_dns
                .custom_domains()
                .iter()
                .any(|d| d.domain == "verified-admin-push.example"),
            "User must receive rule pushed by Admin over TCP"
        );

        stop_lan_sync_services(&admin);
        stop_lan_sync_services(&user);
    }

    #[test]
    fn test_reset_app_on_user_breaks_admin_sync() {
        let admin_dir = tempfile::tempdir().expect("admin tempdir");
        let user_dir = tempfile::tempdir().expect("user tempdir");

        let admin = global_runtime()
            .block_on(init_engine_inner(
                admin_dir.path().to_string_lossy().to_string(),
                "Admin-PC".to_string(),
                0,
            ))
            .expect("init admin");
        let user = global_runtime()
            .block_on(init_engine_inner(
                user_dir.path().to_string_lossy().to_string(),
                "User-Phone".to_string(),
                0,
            ))
            .expect("init user");

        *admin.device_role.write().unwrap() = "admin".to_string();
        admin.onboarding_completed.store(true, Ordering::Relaxed);
        admin.lan_sync_enabled.store(true, Ordering::Relaxed);
        *user.device_role.write().unwrap() = "user".to_string();
        user.onboarding_completed.store(true, Ordering::Relaxed);
        user.lan_sync_enabled.store(true, Ordering::Relaxed);

        let user_port = start_lan_sync_services(&user, 0).expect("start user lan tcp");
        let bound_user_port = user.lan_tcp_port.lock().unwrap().unwrap_or(user_port);

        // Pair User with Admin via QR sync code and verify initial push succeeds
        let exported = config_sync_export_inner(&admin, true).expect("export admin PS1");
        config_sync_apply_inner(&user, exported.sync_code, "Replace".to_string())
            .expect("apply admin PS1");
        let ok_res = send_config_to_lan_peer_inner(
            &admin,
            "127.0.0.1".to_string(),
            bound_user_port,
            "User-Phone".to_string(),
            user.dev_id_str(),
        )
        .expect("initial push must succeed");
        assert!(ok_res.success);

        // Paired User cannot self-reset without Admin authorization (RC-04)
        assert!(
            reset_app_state_inner(&user).is_err(),
            "Paired User must not bypass Admin pairing via reset_app_state_inner"
        );
        // After Admin unpairs the User, standalone reset succeeds and breaks subsequent Admin push
        *user.last_sync_peer_name.lock().unwrap() = None;
        *user.last_sync_peer_id.lock().unwrap() = None;
        let reset_dash = reset_app_state_inner(&user).expect("reset unpaired user app");
        assert!(!reset_dash.onboarding_completed);
        assert!(reset_dash.last_sync_peer_name.is_none());
        assert!(!reset_dash.lan_sync_enabled);
        assert!(user.store.load_trusted_peers().unwrap().is_empty());

        // Even if User restarts LAN listener without rescanning Admin QR, Admin push MUST FAIL
        user.lan_sync_enabled.store(true, Ordering::Relaxed);
        let new_port = start_lan_sync_services(&user, 0).expect("restart user listener");
        let bound_new_port = user.lan_tcp_port.lock().unwrap().unwrap_or(new_port);
        let after_reset = send_config_to_lan_peer_inner(
            &admin,
            "127.0.0.1".to_string(),
            bound_new_port,
            "User-Phone".to_string(),
            user.dev_id_str(),
        );
        assert!(
            after_reset.is_err(),
            "Admin push must fail after User resets app"
        );

        stop_lan_sync_services(&admin);
        stop_lan_sync_services(&user);
    }

    #[test]
    fn test_reset_app_on_admin_clears_vault_and_breaks_sync() {
        let admin_dir = tempfile::tempdir().expect("admin tempdir");
        let admin = global_runtime()
            .block_on(init_engine_inner(
                admin_dir.path().to_string_lossy().to_string(),
                "Admin-PC".to_string(),
                0,
            ))
            .expect("init admin");
        *admin.device_role.write().unwrap() = "admin".to_string();
        admin.onboarding_completed.store(true, Ordering::Relaxed);
        admin.lan_sync_enabled.store(true, Ordering::Relaxed);

        let _ = setup_admin_account_inner(
            &admin,
            "Admin-PC".to_string(),
            "admin@example.com".to_string(),
            "StrongPass!2026".to_string(),
            true,
        )
        .expect("setup admin vault");
        assert!(admin.store.load_admin_vault().unwrap().is_some());

        let reset_dash = reset_app_state_inner(&admin).expect("reset admin app");
        assert!(!reset_dash.onboarding_completed);
        assert!(!reset_dash.lan_sync_enabled);
        assert_eq!(reset_dash.device_role, "user");
        assert!(admin.store.load_admin_vault().unwrap().is_none());
        assert!(admin.store.load_admin_session().unwrap().is_none());
        assert!(list_lan_peers_inner(&admin).unwrap().is_empty());

        let push_res = send_config_to_lan_peer_inner(
            &admin,
            "127.0.0.1".to_string(),
            15354,
            "User-Phone".to_string(),
            "dev_user123".to_string(),
        );
        assert!(push_res.is_err(), "Sync must fail after Admin reset");
    }

    #[test]
    fn test_admin_revoke_lan_peer_hides_and_blocks_sync() {
        let admin_dir = tempfile::tempdir().expect("admin tempdir");
        let admin = global_runtime()
            .block_on(init_engine_inner(
                admin_dir.path().to_string_lossy().to_string(),
                "Admin-PC".to_string(),
                0,
            ))
            .expect("init admin");
        *admin.device_role.write().unwrap() = "admin".to_string();
        admin.onboarding_completed.store(true, Ordering::Relaxed);
        admin.lan_sync_enabled.store(true, Ordering::Relaxed);

        let peers = vec![
            sample_peer("phone-keep", "Phone-Keep"),
            sample_peer("phone-remove", "Phone-Remove"),
        ];
        revoke_lan_peer_inner(&admin, "phone-remove".to_string()).expect("revoke peer");

        let revoked = admin
            .revoked_lan_peer_ids
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        let visible = filter_lan_peers(peers, &revoked, &admin.dev_id_str(), true, 1005);
        assert_eq!(visible.len(), 1);
        assert_eq!(visible[0].dev_id, "phone-keep");

        // Attempting to push to a revoked peer must be rejected immediately
        let blocked = send_config_to_lan_peer_inner(
            &admin,
            "127.0.0.1".to_string(),
            15354,
            "Phone-Remove".to_string(),
            "phone-remove".to_string(),
        );
        assert!(blocked.is_err(), "Push to revoked peer must be rejected");
        stop_lan_sync_services(&admin);
    }

    #[test]
    fn test_reset_app_rotates_identity_so_previously_revoked_device_reappears() {
        let admin_dir = tempfile::tempdir().expect("admin tempdir");
        let user_dir = tempfile::tempdir().expect("user tempdir");

        let admin = global_runtime()
            .block_on(init_engine_inner(
                admin_dir.path().to_string_lossy().to_string(),
                "Admin-PC".to_string(),
                0,
            ))
            .expect("init admin");
        let user = global_runtime()
            .block_on(init_engine_inner(
                user_dir.path().to_string_lossy().to_string(),
                "User-Phone".to_string(),
                0,
            ))
            .expect("init user");

        let old_user_dev_id = user.dev_id_str();
        revoke_lan_peer_inner(&admin, old_user_dev_id.clone()).expect("revoke old user");

        // User performs Reset App -> must rotate identity.key and generate a new dev_id
        let _ = reset_app_state_inner(&user).expect("reset user");
        let new_user_dev_id = user.dev_id_str();
        assert_ne!(
            old_user_dev_id, new_user_dev_id,
            "Reset App must rotate identity.key and dev_id"
        );

        let revoked = admin
            .revoked_lan_peer_ids
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        let visible = filter_lan_peers(
            vec![sample_peer(&new_user_dev_id, "User-Phone")],
            &revoked,
            &admin.dev_id_str(),
            true,
            1005,
        );
        assert_eq!(
            visible.len(),
            1,
            "Reset device with rotated dev_id must reappear on Admin"
        );
        assert_eq!(visible[0].dev_id, new_user_dev_id);
    }

    #[test]
    fn test_clear_revoked_lan_peers_on_scan_unhides_removed_device() {
        let admin_dir = tempfile::tempdir().expect("admin tempdir");
        let admin = global_runtime()
            .block_on(init_engine_inner(
                admin_dir.path().to_string_lossy().to_string(),
                "Admin-Phone".to_string(),
                0,
            ))
            .expect("init admin");
        *admin.device_role.write().unwrap() = "admin".to_string();
        admin.onboarding_completed.store(true, Ordering::Relaxed);
        admin.lan_sync_enabled.store(true, Ordering::Relaxed);

        revoke_lan_peer_inner(&admin, "peer-temp-removed".to_string()).expect("revoke");
        let revoked_before = admin.revoked_lan_peer_ids.lock().unwrap().clone();
        assert!(filter_lan_peers(
            vec![sample_peer("peer-temp-removed", "PC")],
            &revoked_before,
            &admin.dev_id_str(),
            true,
            1005,
        )
        .is_empty());

        // Clicking Scan calls clear_revoked_lan_peers_inner -> removed != banned
        let _ = clear_revoked_lan_peers_inner(&admin).expect("clear revoked");
        let revoked_after = admin.revoked_lan_peer_ids.lock().unwrap().clone();
        assert!(revoked_after.is_empty());
        let visible = filter_lan_peers(
            vec![sample_peer("peer-temp-removed", "PC")],
            &revoked_after,
            &admin.dev_id_str(),
            true,
            1005,
        );
        assert_eq!(visible.len(), 1);
        stop_lan_sync_services(&admin);
    }

    #[test]
    fn test_filter_lan_peers_excludes_self_and_computes_last_seen_delta() {
        let mut stale = sample_peer("stale-peer", "Old-Phone");
        stale.last_seen_unix = 100;
        let fresh = sample_peer("fresh-peer", "New-Phone");
        let own = sample_peer("own-admin", "Own-Admin");

        let filtered = filter_lan_peers(vec![own, stale, fresh], &[], "own-admin", true, 1010);
        assert!(
            !filtered.iter().any(|p| p.dev_id == "own-admin"),
            "own device must never appear in filtered LAN peers"
        );
        let fresh_dto = filtered
            .iter()
            .find(|p| p.dev_id == "fresh-peer")
            .expect("fresh peer must be present");
        assert_eq!(fresh_dto.last_seen_secs_ago, 10);
    }

    #[test]
    fn test_wait_lan_peers_changed_times_out_cleanly_and_wakes_on_notify() {
        let dir = tempfile::tempdir().expect("tempdir");
        let engine = global_runtime()
            .block_on(init_engine_inner(
                dir.path().to_string_lossy().to_string(),
                "Wait-Admin".to_string(),
                0,
            ))
            .expect("init engine");
        *engine.device_role.write().unwrap() = "admin".to_string();
        engine.onboarding_completed.store(true, Ordering::Relaxed);
        engine.lan_sync_enabled.store(false, Ordering::Relaxed);

        // 1) Timeout path returns Ok((false, _)) without hanging
        let (changed_timeout, peers_timeout) = global_runtime()
            .block_on(wait_lan_peers_changed_inner(&engine, 500))
            .expect("wait timeout");
        assert!(!changed_timeout);
        assert!(peers_timeout.is_empty());

        // 2) Reactive wakeup path returns Ok((true, _)) immediately when notified
        let engine_clone = Arc::clone(&engine);
        let handle = global_runtime().spawn(async move {
            tokio::time::sleep(Duration::from_millis(60)).await;
            engine_clone.lan_peer_notify.notify_waiters();
        });
        let (changed_woken, _) = global_runtime()
            .block_on(wait_lan_peers_changed_inner(&engine, 5_000))
            .expect("wait woken");
        let _ = global_runtime().block_on(handle);
        assert!(
            changed_woken,
            "wait_lan_peers_changed must wake reactively on notify"
        );
    }

    #[test]
    fn test_set_lan_sync_enabled_off_clears_tcp_port_and_re_enables_cleanly() {
        let dir = tempfile::tempdir().expect("tempdir");
        let engine = global_runtime()
            .block_on(init_engine_inner(
                dir.path().to_string_lossy().to_string(),
                "Toggle-Admin".to_string(),
                0,
            ))
            .expect("init engine");
        *engine.device_role.write().unwrap() = "admin".to_string();
        engine.onboarding_completed.store(true, Ordering::Relaxed);

        let dash_on = set_lan_sync_enabled_inner(&engine, true).expect("enable lan sync");
        assert!(dash_on.lan_sync_enabled);
        assert!(engine.lan_tcp_port.lock().unwrap().is_some());

        let dash_off = set_lan_sync_enabled_inner(&engine, false).expect("disable lan sync");
        assert!(!dash_off.lan_sync_enabled);
        assert!(engine.lan_tcp_port.lock().unwrap().is_none());
        assert!(list_lan_peers_inner(&engine)
            .expect("list while off")
            .is_empty());

        let push_while_off = send_config_to_lan_peer_inner(
            &engine,
            "127.0.0.1".to_string(),
            15354,
            "Phone".to_string(),
            "phone-id".to_string(),
        );
        assert!(
            push_while_off.is_err(),
            "pushing config while Wi-Fi Sync is OFF must fail explicitly"
        );

        let dash_re_on = set_lan_sync_enabled_inner(&engine, true).expect("re-enable lan sync");
        assert!(dash_re_on.lan_sync_enabled);
        assert!(engine.lan_tcp_port.lock().unwrap().is_some());
        stop_lan_sync_services(&engine);
    }

    #[test]
    fn test_phone_as_admin_pc_as_user_full_lifecycle() {
        let phone_admin_dir = tempfile::tempdir().expect("phone admin tempdir");
        let pc_user_dir = tempfile::tempdir().expect("pc user tempdir");

        let phone_admin = global_runtime()
            .block_on(init_engine_inner(
                phone_admin_dir.path().to_string_lossy().to_string(),
                "Android-Admin".to_string(),
                0,
            ))
            .expect("init phone admin");
        let pc_user = global_runtime()
            .block_on(init_engine_inner(
                pc_user_dir.path().to_string_lossy().to_string(),
                "PC-User".to_string(),
                0,
            ))
            .expect("init pc user");

        *phone_admin.device_role.write().unwrap() = "admin".to_string();
        phone_admin
            .onboarding_completed
            .store(true, Ordering::Relaxed);
        phone_admin.lan_sync_enabled.store(true, Ordering::Relaxed);

        *pc_user.device_role.write().unwrap() = "user".to_string();
        pc_user.onboarding_completed.store(true, Ordering::Relaxed);
        pc_user.lan_sync_enabled.store(true, Ordering::Relaxed);

        let pc_port = start_lan_sync_services(&pc_user, 0).expect("start pc user lan");
        let bound_pc_port = pc_user.lan_tcp_port.lock().unwrap().unwrap_or(pc_port);

        // Unauthorized push before QR pairing must fail
        assert!(send_config_to_lan_peer_inner(
            &phone_admin,
            "127.0.0.1".to_string(),
            bound_pc_port,
            "PC-User".to_string(),
            pc_user.dev_id_str(),
        )
        .is_err());

        // Pair PC-User with Android-Admin QR
        let exported = config_sync_export_inner(&phone_admin, true).expect("export phone admin");
        let dash = config_sync_apply_inner(&pc_user, exported.sync_code, "Replace".to_string())
            .expect("apply phone admin QR on pc");
        assert_eq!(dash.last_sync_peer_name.as_deref(), Some("Android-Admin"));

        // Live push from Android-Admin -> PC-User succeeds
        let push1 = send_config_to_lan_peer_inner(
            &phone_admin,
            "127.0.0.1".to_string(),
            bound_pc_port,
            "PC-User".to_string(),
            pc_user.dev_id_str(),
        )
        .expect("push from phone admin to pc user");
        assert!(push1.success);

        // Reset App on Android-Admin rotates identity and invalidates trust on PC-User
        let old_admin_dev_id = phone_admin.dev_id_str();
        reset_app_state_inner(&phone_admin).expect("reset phone admin");
        assert_ne!(phone_admin.dev_id_str(), old_admin_dev_id);

        *phone_admin.device_role.write().unwrap() = "admin".to_string();
        phone_admin
            .onboarding_completed
            .store(true, Ordering::Relaxed);
        phone_admin.lan_sync_enabled.store(true, Ordering::Relaxed);

        assert!(
            send_config_to_lan_peer_inner(
                &phone_admin,
                "127.0.0.1".to_string(),
                bound_pc_port,
                "PC-User".to_string(),
                pc_user.dev_id_str(),
            )
            .is_err(),
            "PC-User must reject push from reset Android-Admin with rotated key"
        );

        // Rotated Android-Admin QR must be rejected while PC-User is still pinned to the old Admin key (RC-02)
        let exported2 = config_sync_export_inner(&phone_admin, true).expect("export rotated");
        assert!(
            config_sync_apply_inner(&pc_user, exported2.sync_code.clone(), "Replace".to_string())
                .is_err(),
            "Paired User must reject sync code from a rotated Admin key until unpaired"
        );
        // After unpairing PC-User, re-pairing with the rotated Android-Admin QR succeeds
        *pc_user.last_sync_peer_name.lock().unwrap() = None;
        *pc_user.last_sync_peer_id.lock().unwrap() = None;
        config_sync_apply_inner(&pc_user, exported2.sync_code, "Replace".to_string())
            .expect("re-pair rotated phone admin");
        let push2 = send_config_to_lan_peer_inner(
            &phone_admin,
            "127.0.0.1".to_string(),
            bound_pc_port,
            "PC-User".to_string(),
            pc_user.dev_id_str(),
        )
        .expect("push after re-pairing");
        assert!(push2.success);

        stop_lan_sync_services(&phone_admin);
        stop_lan_sync_services(&pc_user);
    }

    #[test]
    fn test_removed_peer_unhidden_by_scan_requires_repairing_before_push() {
        let admin_dir = tempfile::tempdir().expect("admin tempdir");
        let user_dir = tempfile::tempdir().expect("user tempdir");

        let admin = global_runtime()
            .block_on(init_engine_inner(
                admin_dir.path().to_string_lossy().to_string(),
                "Admin-PC".to_string(),
                0,
            ))
            .expect("init admin");
        let user = global_runtime()
            .block_on(init_engine_inner(
                user_dir.path().to_string_lossy().to_string(),
                "User-Phone".to_string(),
                0,
            ))
            .expect("init user");

        *admin.device_role.write().unwrap() = "admin".to_string();
        admin.onboarding_completed.store(true, Ordering::Relaxed);
        admin.lan_sync_enabled.store(true, Ordering::Relaxed);
        *user.device_role.write().unwrap() = "user".to_string();
        user.onboarding_completed.store(true, Ordering::Relaxed);
        user.lan_sync_enabled.store(true, Ordering::Relaxed);

        let user_port = start_lan_sync_services(&user, 0).expect("start user lan");
        let bound_user_port = user.lan_tcp_port.lock().unwrap().unwrap_or(user_port);

        let exported = config_sync_export_inner(&admin, true).expect("export");
        config_sync_apply_inner(&user, exported.sync_code, "Replace".to_string()).expect("apply");
        assert!(send_config_to_lan_peer_inner(
            &admin,
            "127.0.0.1".to_string(),
            bound_user_port,
            "User-Phone".to_string(),
            user.dev_id_str(),
        )
        .is_ok());

        // Admin removes peer (x) -> hidden & push blocked
        let user_dev_id = user.dev_id_str();
        revoke_lan_peer_inner(&admin, user_dev_id.clone()).expect("revoke");
        assert!(send_config_to_lan_peer_inner(
            &admin,
            "127.0.0.1".to_string(),
            bound_user_port,
            "User-Phone".to_string(),
            user_dev_id.clone(),
        )
        .is_err());

        // Clicking Scan clears revoked list -> peer reappears (removed != banned)
        clear_revoked_lan_peers_inner(&admin).expect("clear revoked on scan");
        let revoked_after = admin.revoked_lan_peer_ids.lock().unwrap().clone();
        let visible = filter_lan_peers(
            vec![sample_peer(&user_dev_id, "User-Phone")],
            &revoked_after,
            &admin.dev_id_str(),
            true,
            1005,
        );
        assert_eq!(visible.len(), 1);

        // Paired User cannot self-reset; after Admin unpairs, reset and re-pair works cleanly
        assert!(reset_app_state_inner(&user).is_err());
        *user.last_sync_peer_name.lock().unwrap() = None;
        *user.last_sync_peer_id.lock().unwrap() = None;
        reset_app_state_inner(&user).expect("reset unpaired user");
        *user.device_role.write().unwrap() = "user".to_string();
        user.onboarding_completed.store(true, Ordering::Relaxed);
        user.lan_sync_enabled.store(true, Ordering::Relaxed);
        let new_port = start_lan_sync_services(&user, 0).expect("restart user lan");
        let new_bound_port = user.lan_tcp_port.lock().unwrap().unwrap_or(new_port);
        assert!(
            send_config_to_lan_peer_inner(
                &admin,
                "127.0.0.1".to_string(),
                new_bound_port,
                "User-Phone".to_string(),
                user.dev_id_str(),
            )
            .is_err(),
            "unpaired device must still require QR scan before accepting push"
        );

        let exported2 = config_sync_export_inner(&admin, true).expect("export2");
        config_sync_apply_inner(&user, exported2.sync_code, "Replace".to_string())
            .expect("re-pair user");
        let push_repaired = send_config_to_lan_peer_inner(
            &admin,
            "127.0.0.1".to_string(),
            new_bound_port,
            "User-Phone".to_string(),
            user.dev_id_str(),
        )
        .expect("push after re-pair");
        assert!(push_repaired.success);

        stop_lan_sync_services(&admin);
        stop_lan_sync_services(&user);
    }

    #[test]
    fn test_config_sync_apply_rejects_corrupt_payload_without_clobbering_state() {
        let user_dir = tempfile::tempdir().expect("user tempdir");
        let user = global_runtime()
            .block_on(init_engine_inner(
                user_dir.path().to_string_lossy().to_string(),
                "User-Phone".to_string(),
                0,
            ))
            .expect("init user");
        user.dns_filter
            .write()
            .unwrap()
            .add_custom_domain("keep-existing.example")
            .expect("add domain");

        for bad in ["", "NOT_A_PS1_CODE", "PS1:corrupted!!!payload"] {
            assert!(
                config_sync_apply_inner(&user, bad.to_string(), "Replace".to_string()).is_err(),
                "malformed payload '{bad}' must be rejected"
            );
        }

        let dns_guard = user.dns_filter.read().unwrap();
        let domains = dns_guard.custom_domains();
        assert!(
            domains.iter().any(|d| d.domain == "keep-existing.example"),
            "failed sync apply must never clobber existing DNS rules"
        );
    }

    #[test]
    fn test_paired_user_locks_wifi_sync_and_rejects_other_admin_manual_code() {
        let admin_a_dir = tempfile::tempdir().expect("admin a dir");
        let admin_b_dir = tempfile::tempdir().expect("admin b dir");
        let user_dir = tempfile::tempdir().expect("user dir");

        let admin_a = global_runtime()
            .block_on(init_engine_inner_with_options(
                admin_a_dir.path().to_string_lossy().to_string(),
                "Admin-Alpha".to_string(),
                0,
                false,
            ))
            .expect("init admin a");
        let admin_b = global_runtime()
            .block_on(init_engine_inner_with_options(
                admin_b_dir.path().to_string_lossy().to_string(),
                "Admin-Beta".to_string(),
                0,
                false,
            ))
            .expect("init admin b");
        let user = global_runtime()
            .block_on(init_engine_inner_with_options(
                user_dir.path().to_string_lossy().to_string(),
                "User-Phone".to_string(),
                0,
                false,
            ))
            .expect("init user");
        set_device_role_inner(&user, "user".to_string()).expect("set user role");

        let code_a = config_sync_export_inner(&admin_a, true).expect("export a");
        let dash = config_sync_apply_inner(&user, code_a.sync_code.clone(), "Replace".to_string())
            .expect("pair with admin a");
        assert!(dash.lan_sync_enabled, "pairing must force Wi-Fi Sync ON");

        // Paired user cannot disable Wi-Fi Sync
        let disable_res = set_lan_sync_enabled_inner(&user, false);
        assert!(
            disable_res.is_err(),
            "paired user must not be allowed to disable Wi-Fi Sync"
        );

        // Another Admin's code must be rejected by inspect (UI QR & Manual gate)
        let code_b = config_sync_export_inner(&admin_b, true).expect("export b");
        assert!(
            config_sync_inspect_inner(&user, code_b.sync_code).is_err(),
            "inspect must reject code from a different Admin"
        );

        // Paired Admin A's code is still accepted
        assert!(config_sync_inspect_inner(&user, code_a.sync_code).is_ok());

        stop_lan_sync_services(&user);
    }

    #[test]
    fn test_incoming_lan_push_wakes_user_notify_and_respects_include_settings_false() {
        let admin_dir = tempfile::tempdir().expect("admin dir");
        let user_dir = tempfile::tempdir().expect("user dir");

        let admin = global_runtime()
            .block_on(init_engine_inner_with_options(
                admin_dir.path().to_string_lossy().to_string(),
                "Admin-PC".to_string(),
                0,
                false,
            ))
            .expect("init admin");
        let user = global_runtime()
            .block_on(init_engine_inner_with_options(
                user_dir.path().to_string_lossy().to_string(),
                "User-Phone".to_string(),
                0,
                false,
            ))
            .expect("init user");

        admin.lan_sync_enabled.store(true, Ordering::Relaxed);
        set_device_role_inner(&user, "user".to_string()).expect("set user role");
        user.lan_sync_enabled.store(true, Ordering::Relaxed);
        let bound_port = start_lan_sync_services(&user, 0).expect("start user lan");

        // Pair User with Admin first
        let init_code = config_sync_export_inner(&admin, true).expect("init export");
        config_sync_apply_inner(&user, init_code.sync_code, "Replace".to_string())
            .expect("pair user");

        // User sets Light theme, Admin has Dark theme + include_settings = false
        *user.theme.write().unwrap() = ThemeModePreference::Light;
        *admin.theme.write().unwrap() = ThemeModePreference::Dark;
        admin
            .dns_filter
            .write()
            .unwrap()
            .add_custom_domain("pushed-live.example")
            .expect("add domain");
        let _ = config_sync_export_inner(&admin, false).expect("set include_settings false");

        let user_waiter = Arc::clone(&user);
        let wait_handle = global_runtime()
            .spawn(async move { wait_lan_peers_changed_inner(&user_waiter, 5000).await });
        std::thread::sleep(Duration::from_millis(60));

        let push_res = send_config_to_lan_peer_inner(
            &admin,
            "127.0.0.1".to_string(),
            bound_port,
            "User-Phone".to_string(),
            user.dev_id_str(),
        )
        .expect("push to user");
        assert!(push_res.success);

        let (changed, _) = global_runtime()
            .block_on(wait_handle)
            .expect("join waiter")
            .expect("wait result");
        assert!(
            changed,
            "User wait_lan_peers_changed must wake up on incoming push"
        );

        assert!(
            user.dns_filter
                .read()
                .unwrap()
                .custom_domains()
                .iter()
                .any(|d| d.domain == "pushed-live.example"),
            "User must receive pushed custom domain"
        );
        assert_eq!(
            *user.theme.read().unwrap(),
            ThemeModePreference::Light,
            "User theme must be preserved when Admin disabled Include Security & Theme Settings"
        );

        stop_lan_sync_services(&admin);
        stop_lan_sync_services(&user);
    }

    #[test]
    fn test_init_dns_only_does_not_bind_lan_sync_or_mutate_persisted_flag() {
        let dir = tempfile::tempdir().expect("vpn dir");
        let ui = global_runtime()
            .block_on(init_engine_inner_with_options(
                dir.path().to_string_lossy().to_string(),
                "Phone-UI".to_string(),
                0,
                false,
            ))
            .expect("init ui");
        ui.onboarding_completed.store(true, Ordering::Relaxed);
        ui.lan_sync_enabled.store(true, Ordering::Relaxed);
        ui.persist_dns_rules().expect("persist");
        drop(ui);

        let vpn = global_runtime()
            .block_on(init_engine_inner_with_options(
                dir.path().to_string_lossy().to_string(),
                "AdSinkDNS-VPN".to_string(),
                0,
                false,
            ))
            .expect("init vpn dns only");
        assert!(vpn.lan_sync_enabled.load(Ordering::Relaxed));
        assert!(vpn.lan_tcp_port.lock().unwrap().is_none());
        assert!(vpn.lan_discovery.lock().unwrap().is_none());
    }

    #[test]
    fn test_windows_startup_restores_all_persisted_options_before_ui() {
        let dir = tempfile::tempdir().expect("win startup dir");
        let dir_str = dir.path().to_string_lossy().to_string();

        // First session: configure every persisted option to non-default values
        let first = global_runtime()
            .block_on(init_engine_inner_with_options(
                dir_str.clone(),
                "Win-Desktop-Admin".to_string(),
                0,
                false,
            ))
            .expect("init first session");
        set_onboarding_completed_inner(&first, true).expect("onboarding");
        set_open_in_background_inner(&first, true).expect("open_in_background");
        set_launch_at_startup_inner(&first, true).expect("launch_at_startup");
        set_safesearch_enabled_inner(&first, true).expect("safesearch");
        set_extended_safesearch_enabled_inner(&first, true).expect("extended_safesearch");
        set_kill_switch_inner(&first, false).expect("kill_switch");
        set_screen_off_cutoff_inner(&first, false).expect("screen_off");
        set_theme_preference_inner(&first, ThemeModePreference::Light).expect("theme");
        set_lan_sync_enabled_inner(&first, true).expect("lan_sync");
        set_auto_sync_enabled_inner(&first, true).expect("auto_sync");
        toggle_filter_list_inner(&first, 5, true).expect("enable ref 5");
        add_custom_filter_or_rule_inner(&first, "startup-block.example".to_string())
            .expect("add custom domain");
        first.desired_shield_active.store(true, Ordering::Relaxed);
        first.persist_dns_rules().expect("persist dns");
        first.persist_firewall_rules().expect("persist fw");
        first.persist_settings().expect("persist settings");
        stop_lan_sync_services(&first);
        drop(first);

        // Second session (simulating Windows --startup boot in tray)
        let restarted = global_runtime()
            .block_on(init_engine_inner_with_options(
                dir_str,
                "Win-Desktop-Admin".to_string(),
                0,
                false,
            ))
            .expect("init restarted session");
        let dash = get_dashboard_state_inner(&restarted).expect("dashboard state");

        assert!(dash.onboarding_completed);
        assert!(dash.desired_shield_active);
        assert!(dash.open_in_background);
        assert!(dash.launch_at_startup);
        assert!(dash.safesearch_enabled);
        assert!(dash.extended_safesearch_enabled);
        assert!(!dash.kill_switch_armed);
        assert!(!dash.screen_off_cutoff);
        assert_eq!(dash.theme, ThemeModePreference::Light);
        assert!(dash.lan_sync_enabled);
        assert!(dash.auto_sync_enabled);
        assert!(
            dash.filter_catalog.iter().any(|c| c.id == 5 && c.enabled),
            "REF #5 must remain enabled across restart"
        );
        assert!(
            dash.custom_domains
                .iter()
                .any(|d| d.domain == "startup-block.example" && d.enabled),
            "custom domain rule must be active immediately on startup"
        );

        let lookup = dns_lookup_test_inner(&restarted, "startup-block.example".to_string(), None)
            .expect("dns lookup");
        assert!(
            lookup.blocked,
            "persisted custom rule must block on startup"
        );
    }

    #[test]
    fn test_android_vpn_and_ui_startup_restores_all_persisted_options() {
        let dir = tempfile::tempdir().expect("android startup dir");
        let dir_str = dir.path().to_string_lossy().to_string();
        let admin_dir = tempfile::tempdir().expect("admin dir");

        let admin = global_runtime()
            .block_on(init_engine_inner_with_options(
                admin_dir.path().to_string_lossy().to_string(),
                "Admin-PC".to_string(),
                0,
                false,
            ))
            .expect("init admin");

        let ui = global_runtime()
            .block_on(init_engine_inner_with_options(
                dir_str.clone(),
                "Android-User".to_string(),
                0,
                false,
            ))
            .expect("init android ui");
        set_onboarding_completed_inner(&ui, true).expect("onboarding");
        set_device_role_inner(&ui, "user".to_string()).expect("user role");
        set_launch_at_startup_inner(&ui, true).expect("launch_at_startup");
        set_android_notifications_enabled_inner(&ui, false).expect("notifications off");
        set_safesearch_enabled_inner(&ui, true).expect("safesearch");
        set_extended_safesearch_enabled_inner(&ui, true).expect("extended_safesearch");
        set_kill_switch_inner(&ui, false).expect("kill_switch");
        set_screen_off_cutoff_inner(&ui, false).expect("screen_off");
        set_theme_preference_inner(&ui, ThemeModePreference::Light).expect("theme");
        add_custom_filter_or_rule_inner(&ui, "android-boot-block.example".to_string())
            .expect("add custom rule");

        let code = config_sync_export_inner(&admin, false).expect("export admin code");
        config_sync_apply_inner(&ui, code.sync_code, "Merge".to_string()).expect("pair admin");
        ui.desired_shield_active.store(true, Ordering::Relaxed);
        ui.persist_dns_rules().expect("persist dns");
        ui.persist_firewall_rules().expect("persist fw");
        ui.persist_settings().expect("persist settings");
        stop_lan_sync_services(&ui);
        drop(ui);

        // 1) Headless Android :vpn process (init_dns_only)
        let vpn = global_runtime()
            .block_on(init_engine_inner_with_options(
                dir_str.clone(),
                "AdSinkDNS-VPN".to_string(),
                0,
                false,
            ))
            .expect("init :vpn");
        let vpn_dash = get_dashboard_state_inner(&vpn).expect("vpn dash");
        assert!(vpn_dash.launch_at_startup);
        assert!(!vpn_dash.android_notifications_enabled);
        assert!(vpn_dash.desired_shield_active);
        assert!(vpn_dash.safesearch_enabled);
        assert!(vpn_dash.extended_safesearch_enabled);
        assert!(!vpn_dash.kill_switch_armed);
        assert!(!vpn_dash.screen_off_cutoff);
        assert_eq!(vpn_dash.theme, ThemeModePreference::Light);
        assert!(
            vpn.lan_tcp_port.lock().unwrap().is_some(),
            ":vpn must bind background LAN sync for paired User devices"
        );
        let lookup = dns_lookup_test_inner(&vpn, "android-boot-block.example".to_string(), None)
            .expect("vpn lookup");
        assert!(
            lookup.blocked,
            ":vpn must enforce persisted custom rules on boot"
        );
        stop_lan_sync_services(&vpn);
        drop(vpn);

        // 2) Android Flutter UI process restores paired-User Wi-Fi Sync ON
        let ui_restarted = global_runtime()
            .block_on(init_engine_inner_with_options(
                dir_str,
                "Android-User".to_string(),
                0,
                false,
            ))
            .expect("init restarted ui");
        let ui_dash = get_dashboard_state_inner(&ui_restarted).expect("ui dash");
        assert!(ui_dash.lan_sync_enabled);
        assert_eq!(ui_dash.last_sync_peer_name.as_deref(), Some("Admin-PC"));
        assert!(
            set_lan_sync_enabled_inner(&ui_restarted, false).is_err(),
            "paired Android user must keep Wi-Fi Sync locked ON after restart"
        );
    }

    #[test]
    fn lan_tcp_rejects_unkeyed_ad2_and_wrong_ed25519_key_accepts_paired_admin() {
        use std::io::{BufRead, BufReader, Write};
        use std::net::TcpStream;

        let admin_dir = tempfile::tempdir().expect("admin tempdir");
        let attacker_dir = tempfile::tempdir().expect("attacker tempdir");
        let user_dir = tempfile::tempdir().expect("user tempdir");

        let admin = global_runtime()
            .block_on(init_engine_inner_with_options(
                admin_dir.path().to_string_lossy().to_string(),
                "Admin-PC".to_string(),
                0,
                false,
            ))
            .expect("init admin");
        let attacker = global_runtime()
            .block_on(init_engine_inner_with_options(
                attacker_dir.path().to_string_lossy().to_string(),
                "Admin-PC".to_string(),
                0,
                false,
            ))
            .expect("init attacker");
        let user = global_runtime()
            .block_on(init_engine_inner_with_options(
                user_dir.path().to_string_lossy().to_string(),
                "User-Phone".to_string(),
                0,
                false,
            ))
            .expect("init user");

        set_device_role_inner(&user, "user".to_string()).expect("user role");
        set_onboarding_completed_inner(&admin, true).expect("admin onboarded");
        set_onboarding_completed_inner(&attacker, true).expect("attacker onboarded");
        set_onboarding_completed_inner(&user, true).expect("user onboarded");
        set_lan_sync_enabled_inner(&admin, true).expect("admin lan on");

        // Pair User with real Admin using full Ed25519-signed JSON payload
        let initial_export = config_sync_export_inner(&admin, false).expect("export admin");
        config_sync_apply_inner(&user, initial_export.qr_json, "Replace".to_string())
            .expect("pair user with real admin");

        let user_port = user
            .lan_tcp_port
            .lock()
            .unwrap()
            .expect("paired user must bind LAN TCP listener");

        // 1) Forged unkeyed AD2 code with matching Admin dev_name must be rejected
        add_dns_allow_rule_inner(&attacker, "evil-ad2-bypass.example".to_string())
            .expect("attacker allow rule");
        let forged_ad2 = config_sync_export_inner(&attacker, false)
            .expect("export forged ad2")
            .sync_code;
        assert!(forged_ad2.starts_with("AD2:"));
        {
            let mut stream =
                TcpStream::connect(("127.0.0.1", user_port)).expect("connect user tcp");
            stream
                .write_all(format!("{forged_ad2}\n").as_bytes())
                .expect("write forged ad2");
            let mut resp = String::new();
            BufReader::new(&stream)
                .read_line(&mut resp)
                .expect("read ad2 resp");
            assert!(
                resp.starts_with("ERR:"),
                "unkeyed AD2 payload on LAN TCP must be rejected, got: {resp}"
            );
        }

        // 2) Ed25519-signed JSON from a different key with same Admin dev_name must be rejected
        let attacker_signed = config_sync_export_inner(&attacker, false)
            .expect("export attacker json")
            .qr_json;
        {
            let mut stream =
                TcpStream::connect(("127.0.0.1", user_port)).expect("connect user tcp 2");
            stream
                .write_all(format!("{attacker_signed}\n").as_bytes())
                .expect("write attacker json");
            let mut resp = String::new();
            BufReader::new(&stream)
                .read_line(&mut resp)
                .expect("read attacker resp");
            assert!(
                resp.starts_with("ERR:"),
                "wrong Ed25519 key with spoofed Admin dev_name must be rejected, got: {resp}"
            );
        }
        let dash_after_attacks = get_dashboard_state_inner(&user).expect("user dash");
        assert!(
            !dash_after_attacks
                .allowlist
                .contains(&"evil-ad2-bypass.example".to_string()),
            "rejected LAN sync must not mutate allowlist"
        );

        // 3) Legitimate Ed25519-signed push from paired Admin must succeed
        add_dns_allow_rule_inner(&admin, "trusted-admin.example".to_string())
            .expect("admin allow rule");
        let sync_res = send_config_to_lan_peer_inner(
            &admin,
            "127.0.0.1".to_string(),
            user_port,
            "User-Phone".to_string(),
            user.dev_id_str(),
        );
        assert!(
            sync_res.is_ok(),
            "paired Admin Ed25519-signed LAN push must succeed: {sync_res:?}"
        );
        let dash_after_legit = get_dashboard_state_inner(&user).expect("user dash legit");
        assert!(dash_after_legit
            .allowlist
            .contains(&"trusted-admin.example".to_string()));

        stop_lan_sync_services(&user);
        stop_lan_sync_services(&admin);
    }
}
