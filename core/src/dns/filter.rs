use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io::{BufRead, BufReader, Write};
use std::net::{IpAddr, Ipv6Addr};
use std::path::Path;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::crypto::hash_blake3;
use crate::error::{Error, Result};

const MAX_CUSTOM_FILTER_URL_LEN: usize = 2048;
const FILTER_INDEX_MAGIC: &[u8; 4] = b"ADFI";
const FILTER_INDEX_VERSION: u32 = 1;

const ADSINKDNS_CORE_SEED_DOMAINS: &[&str] = &[
    // Google Ads, AdSense & DoubleClick
    "doubleclick.net",
    "ad.doubleclick.net",
    "static.doubleclick.net",
    "m.doubleclick.net",
    "mediavisor.doubleclick.net",
    "googleads.g.doubleclick.net",
    "pagead2.googlesyndication.com",
    "pagead2.googleadservices.com",
    "googlesyndication.com",
    "afs.googlesyndication.com",
    "adservice.google.com",
    "googleadservices.com",
    // Analytics & Session Replay (d3ward / AdBlock Tester benchmark set)
    "google-analytics.com",
    "ssl.google-analytics.com",
    "analytics.google.com",
    "click.googleanalytics.com",
    "app-measurement.com",
    "hotjar.com",
    "adm.hotjar.com",
    "identify.hotjar.com",
    "insights.hotjar.com",
    "script.hotjar.com",
    "surveys.hotjar.com",
    "careers.hotjar.com",
    "events.hotjar.io",
    "mouseflow.com",
    "cdn.mouseflow.com",
    "o2.mouseflow.com",
    "gtm.mouseflow.com",
    "api.mouseflow.com",
    "tools.mouseflow.com",
    "cdn-test.mouseflow.com",
    "freshmarketer.com",
    "claritybt.freshmarketer.com",
    "fwtracks.freshmarketer.com",
    "luckyorange.com",
    "api.luckyorange.com",
    "realtime.luckyorange.com",
    "cdn.luckyorange.com",
    "w1.luckyorange.com",
    "upload.luckyorange.net",
    "cs.luckyorange.net",
    "settings.luckyorange.net",
    "stats.wp.com",
    "bugsnag.com",
    "notify.bugsnag.com",
    "sessions.bugsnag.com",
    "api.bugsnag.com",
    "app.bugsnag.com",
    "browser.sentry-cdn.com",
    "app.getsentry.com",
    // Major Ad Networks (Amazon, Yahoo, Media.net, Yandex, Criteo, Outbrain, Taboola)
    "advertising-api-eu.amazon.com",
    "aax.amazon-adsystem.com",
    "c.amazon-adsystem.com",
    "s.amazon-adsystem.com",
    "amazon-adsystem.com",
    "adtago.s3.amazonaws.com",
    "analyticsengine.s3.amazonaws.com",
    "analytics.s3.amazonaws.com",
    "advice-ads.s3.amazonaws.com",
    "ads.yahoo.com",
    "analytics.yahoo.com",
    "geo.yahoo.com",
    "udc.yahoo.com",
    "udcm.yahoo.com",
    "analytics.query.yahoo.com",
    "partnerads.ysm.yahoo.com",
    "log.fc.yahoo.com",
    "gemini.yahoo.com",
    "adtech.yahooinc.com",
    "media.net",
    "static.media.net",
    "adservetx.media.net",
    "an.yandex.ru",
    "appmetrica.yandex.ru",
    "adfstat.yandex.ru",
    "metrika.yandex.ru",
    "offerwall.yandex.net",
    "adfox.yandex.ru",
    "bat.bing.com",
    "adnxs.com",
    "criteo.com",
    "criteo.net",
    "outbrain.com",
    "taboola.com",
    "scorecardresearch.com",
    "quantserve.com",
    "mixpanel.com",
    "amplitude.com",
    "appsflyer.com",
    "adjust.com",
    "branch.io",
    "ads.pubmatic.com",
    "rubiconproject.com",
    "openx.net",
    "casalemedia.com",
    "smartadserver.com",
    "moatads.com",
    "exoclick.com",
    "syndication.exdynsrv.com",
    "popads.net",
    "propellerads.com",
    // Social & Mobile Ad SDKs (Facebook, TikTok, Twitter, LinkedIn, Pinterest, Reddit, Snapchat, Unity)
    "analytics.tiktok.com",
    "ads.tiktok.com",
    "ads-api.tiktok.com",
    "ads-sg.tiktok.com",
    "analytics-sg.tiktok.com",
    "business-api.tiktok.com",
    "log.byteoversea.com",
    "pixel.facebook.com",
    "an.facebook.com",
    "ads-api.twitter.com",
    "analytics.twitter.com",
    "ads.linkedin.com",
    "analytics.pointdrive.linkedin.com",
    "ads.pinterest.com",
    "log.pinterest.com",
    "trk.pinterest.com",
    "events.reddit.com",
    "events.redditmedia.com",
    "tr.snapchat.com",
    "auction.unityads.unity3d.com",
    "webview.unityads.unity3d.com",
    "config.unityads.unity3d.com",
    "adserver.unityads.unity3d.com",
    "applovin.com",
    "vungle.com",
    "chartboost.com",
    "ironsrc.com",
    // OEM & OS Telemetry (Xiaomi, Huawei, Samsung, Oppo, Realme, OnePlus, Apple, Microsoft)
    "vortex.data.microsoft.com",
    "settings-win.data.microsoft.com",
    "telemetry.microsoft.com",
    "watson.telemetry.microsoft.com",
    "telemetry.mozilla.org",
    "data.mistat.xiaomi.com",
    "data.mistat.india.xiaomi.com",
    "data.mistat.rus.xiaomi.com",
    "sdkconfig.ad.xiaomi.com",
    "sdkconfig.ad.intl.xiaomi.com",
    "tracking.rus.miui.com",
    "metrics.data.hicloud.com",
    "metrics2.data.hicloud.com",
    "grs.hicloud.com",
    "logservice.hicloud.com",
    "logservice1.hicloud.com",
    "logbak.hicloud.com",
    "samsungads.com",
    "smetrics.samsung.com",
    "nmetrics.samsung.com",
    "samsung-com.112.2o7.net",
    "analytics-api.samsunghealthcn.com",
    "adsfs.oppomobile.com",
    "adx.ads.oppomobile.com",
    "ck.ads.oppomobile.com",
    "data.ads.oppomobile.com",
    "iot-eu-logser.realme.com",
    "iot-logser.realme.com",
    "bdapi-ads.realmemobile.com",
    "bdapi-in-ads.realmemobile.com",
    "click.oneplus.cn",
    "open.oneplus.net",
    "iadsdk.apple.com",
    "metrics.icloud.com",
    "metrics.mzstatic.com",
    "api-adservices.apple.com",
    "books-analytics-events.apple.com",
    "weather-analytics-events.apple.com",
    "notes-analytics-events.apple.com",
    // CanYouBlockIt (Standard + Extreme Test) & Tag Managers / Consent / Popup Ad Networks
    "googletagmanager.com",
    "www.googletagmanager.com",
    "tagmanager.google.com",
    "12ezo5v60.com",
    "fvcwqkkqmuv.com",
    "ybs2ffs7v.com",
    "steadfastsystem.com",
    "bannersnack.com",
    "cdn.bannersnack.com",
    "fluidplayer.com",
    "cdn.fluidplayer.com",
    "iubenda.com",
    "cdn.iubenda.com",
    "www.iubenda.com",
    "adcash.com",
    "HilltopAds.net",
    "hilltopads.net",
    "clickadu.com",
    "adsterra.com",
    "juicyads.com",
    "trafficjunky.net",
    "trafficstars.com",
    "revcontent.com",
    "mgid.com",
    "zedo.com",
    "adroll.com",
    "bidswitch.net",
    "sharethrough.com",
    "triplelift.com",
    "indexww.com",
    "33across.com",
    "gumgum.com",
    "sovrn.com",
    "lijit.com",
    "teads.tv",
    "adform.net",
    "flashtalking.com",
    "serving-sys.com",
    "sizmek.com",
    "innovid.com",
    "spotxchange.com",
    "springserve.com",
    "advertising.com",
];

/// Essential printer driver, setup, and OS driver update domains protected from
/// accidental blocking by third-party filter catalogs (explicit user Custom Rules
/// still take precedence).
const ESSENTIAL_PRINTER_AND_DRIVER_ALLOWLIST: &[&str] = &[
    // Windows Update & OS driver / certificate delivery
    "windowsupdate.com",
    "update.microsoft.com",
    "delivery.mp.microsoft.com",
    "ctldl.windowsupdate.com",
    // HP / HP Smart / DeskJet / OfficeJet / LaserJet
    "hpsmart.com",
    "hpeprint.com",
    "hpconnected.com",
    "hpbp.io",
    "wpp.api.hp.com",
    "support.hp.com",
    "ftp.hp.com",
    "hpcloud.hp.com",
    "print.hp.com",
    // Epson, Brother, Canon, Lexmark driver & print endpoints
    "download.ebz.epson.net",
    "epsonconnect.com",
    "support.brother.com",
    "download.brother.com",
    "gdlp01.c-wss.com",
    "download.lexmark.com",
];

/// Returns true for local LAN, mDNS, WSD/IPP printer, single-label, and reverse-DNS
/// domains that must never be sinkholed and should be resolved via local LAN DNS.
pub fn is_local_lan_domain(domain: &str) -> bool {
    let cleaned = normalize_domain(domain);
    if cleaned.is_empty() {
        return false;
    }
    if !cleaned.contains('.') {
        return true;
    }
    const LOCAL_SUFFIXES: &[&str] = &[
        ".local",
        ".lan",
        ".home",
        ".home.arpa",
        ".localdomain",
        ".internal",
        ".fritz.box",
        ".in-addr.arpa",
        ".ip6.arpa",
    ];
    if LOCAL_SUFFIXES
        .iter()
        .any(|suffix| cleaned.ends_with(suffix))
    {
        return true;
    }
    const DNS_SD_PREFIXES: &[&str] = &[
        "_ipp._tcp.",
        "_ipps._tcp.",
        "_printer._tcp.",
        "_pdl-datastream._tcp.",
        "_scanner._tcp.",
    ];
    DNS_SD_PREFIXES
        .iter()
        .any(|prefix| cleaned.starts_with(prefix))
        && LOCAL_SUFFIXES
            .iter()
            .any(|suffix| cleaned.ends_with(suffix))
}

fn is_essential_printer_or_driver_domain(domain: &str) -> bool {
    matches_domain_or_parent(domain, |candidate| {
        ESSENTIAL_PRINTER_AND_DRIVER_ALLOWLIST.contains(&candidate)
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DnsVerdict {
    Allow,
    Block(&'static str),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FilterCatalogEntry {
    pub id: u16,
    pub name: String,
    pub url: String,
    pub rules_count: usize,
    pub enabled: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustomFilterList {
    pub url: String,
    pub enabled: bool,
    pub rules_count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustomDomainRule {
    pub domain: String,
    pub enabled: bool,
}

const TAG_CUSTOM_RULE: u16 = 0;
const TAG_CUSTOM_LIST: u16 = 100;

#[inline]
fn domain_hash64(domain: &str) -> u64 {
    let digest = blake3::hash(domain.as_bytes());
    let bytes = digest.as_bytes();
    u64::from_le_bytes([
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
    ])
}

fn sorted_unique_hashes<I, S>(domains: I) -> Vec<u64>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut hashes: Vec<u64> = domains
        .into_iter()
        .map(|d| domain_hash64(d.as_ref()))
        .collect();
    hashes.sort_unstable();
    hashes.dedup();
    hashes.shrink_to_fit();
    hashes
}

struct ParsedFilterList {
    blocked: HashSet<String>,
    exceptions: HashSet<String>,
}

#[derive(Debug, Clone)]
pub struct DnsFilterEngine {
    catalog: Vec<FilterCatalogEntry>,
    catalog_hashes: HashMap<u16, Vec<u64>>,
    catalog_exception_hashes: HashMap<u16, Vec<u64>>,
    custom_lists: Vec<CustomFilterList>,
    custom_list_hashes: HashMap<String, Vec<u64>>,
    custom_list_exception_hashes: HashMap<String, Vec<u64>>,
    custom_domains: Vec<CustomDomainRule>,
    manual_hosts_blocklist: HashSet<String>,
    active_hashes: Vec<u64>,
    active_tags: Vec<u16>,
    active_exception_hashes: Vec<u64>,
    allowlist: HashSet<String>,
}

impl DnsFilterEngine {
    pub fn new() -> Self {
        let mut seed_domains = HashSet::with_capacity(ADSINKDNS_CORE_SEED_DOMAINS.len());
        for domain in ADSINKDNS_CORE_SEED_DOMAINS {
            let cleaned = normalize_domain(domain);
            if !cleaned.is_empty() {
                seed_domains.insert(cleaned);
            }
        }
        let seed_hashes = sorted_unique_hashes(seed_domains.iter());
        let seed_count = seed_hashes.len();

        let catalog = vec![
            FilterCatalogEntry {
                id: 1,
                name: "AdSinkDNS Core".to_string(),
                url: "builtin://adsinkdns-core".to_string(),
                rules_count: seed_count,
                enabled: true,
            },
            FilterCatalogEntry {
                id: 2,
                name: "EasyPrivacy".to_string(),
                url: "https://easylist.to/easylist/easyprivacy.txt".to_string(),
                rules_count: 0,
                enabled: true,
            },
            FilterCatalogEntry {
                id: 3,
                name: "StevenBlack Unified Hosts".to_string(),
                url: "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts".to_string(),
                rules_count: 0,
                enabled: true,
            },
            FilterCatalogEntry {
                id: 4,
                name: "AdGuard DNS Filter".to_string(),
                url: "https://adguardteam.github.io/AdGuardSDNSFilter/Filters/filter.txt"
                    .to_string(),
                rules_count: 0,
                enabled: true,
            },
            FilterCatalogEntry {
                id: 5,
                name: "Phishing Army".to_string(),
                url: "https://phishing.army/download/phishing_army_blocklist.txt".to_string(),
                rules_count: 0,
                enabled: false,
            },
            FilterCatalogEntry {
                id: 6,
                name: "HaGeZi Multi PRO".to_string(),
                url: "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/domains/pro.txt"
                    .to_string(),
                rules_count: 0,
                enabled: false,
            },
            FilterCatalogEntry {
                id: 7,
                name: "OISD Big".to_string(),
                url: "https://big.oisd.nl/domainswild2".to_string(),
                rules_count: 0,
                enabled: false,
            },
            FilterCatalogEntry {
                id: 8,
                name: "Peter Lowe's List".to_string(),
                url: "https://pgl.yoyo.org/adservers/serverlist.php?hostformat=hosts&showintro=0&mimetype=plaintext"
                    .to_string(),
                rules_count: 0,
                enabled: false,
            },
            FilterCatalogEntry {
                id: 9,
                name: "HaGeZi Windows & Office Tracker".to_string(),
                url: "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/domains/native.winoffice.txt"
                    .to_string(),
                rules_count: 0,
                enabled: false,
            },
            FilterCatalogEntry {
                id: 10,
                name: "URLHaus".to_string(),
                url: "https://urlhaus.abuse.ch/downloads/hostfile/".to_string(),
                rules_count: 0,
                enabled: false,
            },
            FilterCatalogEntry {
                id: 11,
                name: "WindowsSpyBlocker (Spy)".to_string(),
                url: "https://raw.githubusercontent.com/crazy-max/WindowsSpyBlocker/master/data/hosts/spy.txt"
                    .to_string(),
                rules_count: 0,
                enabled: false,
            },
            FilterCatalogEntry {
                id: 12,
                name: "HaGeZi Samsung Tracker".to_string(),
                url: "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/domains/native.samsung.txt"
                    .to_string(),
                rules_count: 0,
                enabled: false,
            },
            FilterCatalogEntry {
                id: 13,
                name: "HaGeZi TikTok Tracker".to_string(),
                url: "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/domains/native.tiktok.txt"
                    .to_string(),
                rules_count: 0,
                enabled: false,
            },
            FilterCatalogEntry {
                id: 14,
                name: "HaGeZi Gambling".to_string(),
                url: "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/domains/gambling.txt"
                    .to_string(),
                rules_count: 0,
                enabled: false,
            },
        ];

        let mut catalog_hashes = HashMap::new();
        catalog_hashes.insert(1, seed_hashes);

        let mut engine = Self {
            catalog,
            catalog_hashes,
            catalog_exception_hashes: HashMap::new(),
            custom_lists: Vec::new(),
            custom_list_hashes: HashMap::new(),
            custom_list_exception_hashes: HashMap::new(),
            custom_domains: Vec::new(),
            manual_hosts_blocklist: HashSet::new(),
            active_hashes: Vec::new(),
            active_tags: Vec::new(),
            active_exception_hashes: Vec::new(),
            allowlist: HashSet::new(),
        };
        engine.rebuild_active_blocklist();
        engine
    }

    pub fn add_block_rule(&mut self, domain: &str) {
        let cleaned = normalize_domain(domain);
        if cleaned.is_empty()
            || !is_valid_host_domain(&cleaned)
            || is_ignorable_host_entry(&cleaned)
        {
            return;
        }
        if let Some(existing) = self.custom_domains.iter_mut().find(|r| r.domain == cleaned) {
            existing.enabled = true;
        } else {
            self.custom_domains.push(CustomDomainRule {
                domain: cleaned,
                enabled: true,
            });
        }
        self.rebuild_active_blocklist();
    }

    pub fn remove_block_rule(&mut self, domain: &str) -> bool {
        let cleaned = normalize_domain(domain);
        if cleaned.is_empty() {
            return false;
        }
        let orig_len = self.custom_domains.len();
        self.custom_domains.retain(|r| r.domain != cleaned);
        let removed_custom = self.custom_domains.len() != orig_len;
        let removed_manual = self.manual_hosts_blocklist.remove(&cleaned);
        let removed = removed_custom || removed_manual;
        if removed {
            self.rebuild_active_blocklist();
        }
        removed
    }

    pub fn add_allow_rule(&mut self, domain: &str) {
        let cleaned = normalize_domain(domain);
        if !cleaned.is_empty() {
            self.allowlist.insert(cleaned);
        }
    }

    pub fn remove_allow_rule(&mut self, domain: &str) -> bool {
        let cleaned = normalize_domain(domain);
        self.allowlist.remove(&cleaned)
    }

    /// Returns only manual/custom domain block rules (excluding built-in catalog `REF #1..#5`
    /// and `custom_lists`) for backward compatibility with existing callers and storage tests.
    pub fn blocklist_rules(&self) -> Vec<String> {
        let mut combined: HashSet<String> = self.manual_hosts_blocklist.clone();
        for rule in &self.custom_domains {
            if rule.enabled {
                combined.insert(rule.domain.clone());
            }
        }
        let mut rules: Vec<String> = combined.into_iter().collect();
        rules.sort();
        rules
    }

    pub fn allowlist_rules(&self) -> Vec<String> {
        let mut rules: Vec<String> = self.allowlist.iter().cloned().collect();
        rules.sort();
        rules
    }

    /// Loads standard `hosts`-format blocklists (`0.0.0.0 tracker.example` / `127.0.0.1 ...` / `:: ...`).
    /// Returns the number of newly inserted unique domains.
    pub fn load_hosts_file(&mut self, path: &Path) -> Result<usize> {
        let file = File::open(path)?;
        let mut reader = BufReader::new(file);
        let mut added = 0usize;
        let mut raw_line = Vec::new();

        loop {
            raw_line.clear();
            let bytes_read = reader.read_until(b'\n', &mut raw_line)?;
            if bytes_read == 0 {
                break;
            }
            let lossy = String::from_utf8_lossy(&raw_line);
            let line = lossy.trim_end_matches(&['\r', '\n'][..]);
            let no_bom = line.trim_start_matches('\u{FEFF}');
            let without_comment = no_bom.split('#').next().unwrap_or("");
            let trimmed = without_comment.trim();
            if trimmed.is_empty() {
                continue;
            }

            let mut tokens = trimmed.split_ascii_whitespace();
            let Some(ip_token) = tokens.next() else {
                continue;
            };
            let Ok(ip) = IpAddr::from_str(ip_token) else {
                continue;
            };
            if !ip.is_unspecified() && !ip.is_loopback() {
                continue;
            }

            for host_token in tokens {
                let cleaned = normalize_domain(host_token);
                if is_ignorable_host_entry(&cleaned) || !is_valid_host_domain(&cleaned) {
                    continue;
                }
                if self.manual_hosts_blocklist.insert(cleaned) {
                    added += 1;
                }
            }
        }

        if added > 0 {
            self.rebuild_active_blocklist();
        }

        Ok(added)
    }

    pub fn catalog_entries(&self) -> &[FilterCatalogEntry] {
        &self.catalog
    }

    pub fn custom_lists(&self) -> &[CustomFilterList] {
        &self.custom_lists
    }

    pub fn custom_domains(&self) -> &[CustomDomainRule] {
        &self.custom_domains
    }

    pub fn enabled_catalog_ids(&self) -> Vec<u16> {
        self.catalog
            .iter()
            .filter(|entry| entry.enabled)
            .map(|entry| entry.id)
            .collect()
    }

    pub fn toggle_catalog_entry(&mut self, id: u16, enabled: bool) -> Result<()> {
        let Some(entry) = self.catalog.iter_mut().find(|entry| entry.id == id) else {
            return Err(Error::MalformedPayload(format!(
                "Unknown filter catalog ID: {id}"
            )));
        };
        entry.enabled = enabled;
        self.rebuild_active_blocklist();
        Ok(())
    }

    pub fn add_custom_url(&mut self, url: &str) -> Result<()> {
        let validated = validate_custom_filter_url(url)?;
        if let Some(existing) = self.custom_lists.iter_mut().find(|l| l.url == validated) {
            existing.enabled = true;
        } else {
            self.custom_lists.push(CustomFilterList {
                url: validated,
                enabled: true,
                rules_count: 0,
            });
        }
        self.rebuild_active_blocklist();
        Ok(())
    }

    pub fn toggle_custom_url(&mut self, url: &str, enabled: bool) -> bool {
        let target = url.trim();
        let Some(entry) = self.custom_lists.iter_mut().find(|l| l.url == target) else {
            return false;
        };
        entry.enabled = enabled;
        self.rebuild_active_blocklist();
        true
    }

    pub fn remove_custom_url(&mut self, url: &str) -> bool {
        let target = url.trim();
        let orig_len = self.custom_lists.len();
        self.custom_lists.retain(|l| l.url != target);
        self.custom_list_hashes.remove(target);
        self.custom_list_exception_hashes.remove(target);
        let removed = self.custom_lists.len() != orig_len;
        if removed {
            self.rebuild_active_blocklist();
        }
        removed
    }

    pub fn add_custom_domain(&mut self, domain: &str) -> Result<()> {
        let cleaned = normalize_domain(domain);
        if cleaned.is_empty()
            || is_ignorable_host_entry(&cleaned)
            || !is_valid_host_domain(&cleaned)
        {
            return Err(Error::MalformedPayload(format!(
                "Invalid custom domain rule: {domain}"
            )));
        }
        if let Some(existing) = self.custom_domains.iter_mut().find(|r| r.domain == cleaned) {
            existing.enabled = true;
        } else {
            self.custom_domains.push(CustomDomainRule {
                domain: cleaned,
                enabled: true,
            });
        }
        self.rebuild_active_blocklist();
        Ok(())
    }

    pub fn toggle_custom_domain(&mut self, domain: &str, enabled: bool) -> bool {
        let cleaned = normalize_domain(domain);
        let Some(entry) = self.custom_domains.iter_mut().find(|r| r.domain == cleaned) else {
            return false;
        };
        entry.enabled = enabled;
        self.rebuild_active_blocklist();
        true
    }

    pub fn remove_custom_domain(&mut self, domain: &str) -> bool {
        self.remove_block_rule(domain)
    }

    pub fn import_url_rules(&mut self, url_or_catalog_id: &str, content: &str) -> Result<usize> {
        let parsed = self.import_url_rules_returning_domains(url_or_catalog_id, content)?;
        Ok(parsed.len())
    }

    pub fn import_url_rules_returning_domains(
        &mut self,
        url_or_catalog_id: &str,
        content: &str,
    ) -> Result<HashSet<String>> {
        let (blocked, _) = self.import_url_rules_returning_parsed(url_or_catalog_id, content)?;
        Ok(blocked)
    }

    pub fn import_url_rules_returning_parsed(
        &mut self,
        url_or_catalog_id: &str,
        content: &str,
    ) -> Result<(HashSet<String>, HashSet<String>)> {
        let trimmed = url_or_catalog_id.trim();
        if let Some(catalog_id) = self.resolve_catalog_target(trimmed) {
            let parsed = parse_filter_list_content(content);
            let hashes = sorted_unique_hashes(parsed.blocked.iter());
            let exception_hashes = sorted_unique_hashes(parsed.exceptions.iter());
            let count = hashes.len();
            self.catalog_hashes.insert(catalog_id, hashes);
            self.catalog_exception_hashes
                .insert(catalog_id, exception_hashes);
            if let Some(entry) = self.catalog.iter_mut().find(|e| e.id == catalog_id) {
                entry.rules_count = count;
            }
            self.rebuild_active_blocklist();
            return Ok((parsed.blocked, parsed.exceptions));
        }

        let validated_url = validate_custom_filter_url(trimmed)?;
        let parsed = parse_filter_list_content(content);
        let hashes = sorted_unique_hashes(parsed.blocked.iter());
        let exception_hashes = sorted_unique_hashes(parsed.exceptions.iter());
        let count = hashes.len();
        if let Some(existing) = self
            .custom_lists
            .iter_mut()
            .find(|l| l.url == validated_url)
        {
            existing.rules_count = count;
        } else {
            self.custom_lists.push(CustomFilterList {
                url: validated_url.clone(),
                enabled: true,
                rules_count: count,
            });
        }
        self.custom_list_hashes
            .insert(validated_url.clone(), hashes);
        self.custom_list_exception_hashes
            .insert(validated_url, exception_hashes);
        self.rebuild_active_blocklist();
        Ok((parsed.blocked, parsed.exceptions))
    }

    pub fn restore_catalog_cached_exceptions(&mut self, id: u16, domains: &[String]) -> Result<()> {
        if !self.catalog.iter().any(|entry| entry.id == id) {
            return Err(Error::MalformedPayload(format!(
                "Unknown filter catalog ID: {id}"
            )));
        }
        let hashes = Self::validated_domain_hashes(domains);
        self.catalog_exception_hashes.insert(id, hashes);
        self.rebuild_active_blocklist();
        Ok(())
    }

    pub fn restore_custom_list_cached_exceptions(
        &mut self,
        url: &str,
        domains: &[String],
    ) -> Result<()> {
        let validated_url = validate_custom_filter_url(url)?;
        let hashes = Self::validated_domain_hashes(domains);
        if !hashes.is_empty() {
            self.custom_list_exception_hashes
                .insert(validated_url, hashes);
            self.rebuild_active_blocklist();
        }
        Ok(())
    }

    fn validated_domain_hashes(domains: &[String]) -> Vec<u64> {
        let mut hashes = Vec::with_capacity(domains.len());
        for raw in domains {
            let cleaned = normalize_domain(raw);
            if !is_ignorable_host_entry(&cleaned) && is_valid_host_domain(&cleaned) {
                hashes.push(domain_hash64(&cleaned));
            }
        }
        hashes.sort_unstable();
        hashes.dedup();
        hashes.shrink_to_fit();
        hashes
    }

    pub fn restore_catalog_cached_domains(&mut self, id: u16, domains: &[String]) -> Result<()> {
        if !self.catalog.iter().any(|entry| entry.id == id) {
            return Err(Error::MalformedPayload(format!(
                "Unknown filter catalog ID: {id}"
            )));
        }
        let mut hashes = Vec::with_capacity(domains.len());
        for raw in domains {
            let cleaned = normalize_domain(raw);
            if !is_ignorable_host_entry(&cleaned) && is_valid_host_domain(&cleaned) {
                hashes.push(domain_hash64(&cleaned));
            }
        }
        hashes.sort_unstable();
        hashes.dedup();
        hashes.shrink_to_fit();
        let count = hashes.len();
        self.catalog_hashes.insert(id, hashes);
        if let Some(entry) = self.catalog.iter_mut().find(|entry| entry.id == id) {
            entry.rules_count = count;
        }
        self.rebuild_active_blocklist();
        Ok(())
    }

    pub fn restore_custom_list_entry(
        &mut self,
        url: &str,
        enabled: bool,
        rules_count: usize,
        cached_domains: &[String],
    ) -> Result<()> {
        let validated_url = validate_custom_filter_url(url)?;
        let mut hashes = Vec::with_capacity(cached_domains.len());
        for raw in cached_domains {
            let cleaned = normalize_domain(raw);
            if !is_ignorable_host_entry(&cleaned) && is_valid_host_domain(&cleaned) {
                hashes.push(domain_hash64(&cleaned));
            }
        }
        hashes.sort_unstable();
        hashes.dedup();
        hashes.shrink_to_fit();

        let final_count = if hashes.is_empty() {
            rules_count
        } else {
            hashes.len()
        };

        if let Some(existing) = self
            .custom_lists
            .iter_mut()
            .find(|l| l.url == validated_url)
        {
            existing.enabled = enabled;
            existing.rules_count = final_count;
        } else {
            self.custom_lists.push(CustomFilterList {
                url: validated_url.clone(),
                enabled,
                rules_count: final_count,
            });
        }

        if !hashes.is_empty() {
            self.custom_list_hashes.insert(validated_url, hashes);
        }
        self.rebuild_active_blocklist();
        Ok(())
    }

    pub fn restore_custom_domain_entry(&mut self, domain: &str, enabled: bool) -> Result<()> {
        let cleaned = normalize_domain(domain);
        if cleaned.is_empty()
            || is_ignorable_host_entry(&cleaned)
            || !is_valid_host_domain(&cleaned)
        {
            return Err(Error::MalformedPayload(format!(
                "Invalid persisted custom domain rule: {domain}"
            )));
        }
        if let Some(existing) = self.custom_domains.iter_mut().find(|r| r.domain == cleaned) {
            existing.enabled = enabled;
        } else {
            self.custom_domains.push(CustomDomainRule {
                domain: cleaned,
                enabled,
            });
        }
        self.rebuild_active_blocklist();
        Ok(())
    }

    pub fn rebuild_active_blocklist(&mut self) {
        let mut est_cap = self.manual_hosts_blocklist.len() + self.custom_domains.len();
        for entry in &self.catalog {
            if entry.enabled {
                if let Some(hashes) = self.catalog_hashes.get(&entry.id) {
                    est_cap += hashes.len();
                }
            }
        }
        for list in &self.custom_lists {
            if list.enabled {
                if let Some(hashes) = self.custom_list_hashes.get(&list.url) {
                    est_cap += hashes.len();
                }
            }
        }

        let mut pairs: Vec<(u64, u16)> = Vec::with_capacity(est_cap);
        for domain in &self.manual_hosts_blocklist {
            pairs.push((domain_hash64(domain), TAG_CUSTOM_RULE));
        }
        for rule in &self.custom_domains {
            if rule.enabled {
                pairs.push((domain_hash64(&rule.domain), TAG_CUSTOM_RULE));
            }
        }
        for entry in &self.catalog {
            if entry.enabled {
                if let Some(hashes) = self.catalog_hashes.get(&entry.id) {
                    pairs.extend(hashes.iter().map(|&h| (h, entry.id)));
                }
            }
        }
        for list in &self.custom_lists {
            if list.enabled {
                if let Some(hashes) = self.custom_list_hashes.get(&list.url) {
                    pairs.extend(hashes.iter().map(|&h| (h, TAG_CUSTOM_LIST)));
                }
            }
        }

        // Sorting by (hash, tag) ensures dedup keeps the highest-priority tag:
        // Custom Rule (0) > REF #1..#5 (1..=5) > Custom List (100).
        pairs.sort_unstable();
        pairs.dedup_by_key(|(hash, _)| *hash);

        self.active_hashes.clear();
        self.active_tags.clear();
        self.active_hashes.reserve(pairs.len());
        self.active_tags.reserve(pairs.len());
        for (hash, tag) in pairs {
            self.active_hashes.push(hash);
            self.active_tags.push(tag);
        }
        self.active_hashes.shrink_to_fit();
        self.active_tags.shrink_to_fit();

        let mut exc_cap = 0usize;
        for entry in &self.catalog {
            if entry.enabled {
                if let Some(hashes) = self.catalog_exception_hashes.get(&entry.id) {
                    exc_cap += hashes.len();
                }
            }
        }
        for list in &self.custom_lists {
            if list.enabled {
                if let Some(hashes) = self.custom_list_exception_hashes.get(&list.url) {
                    exc_cap += hashes.len();
                }
            }
        }
        self.active_exception_hashes.clear();
        self.active_exception_hashes.reserve(exc_cap);
        for entry in &self.catalog {
            if entry.enabled {
                if let Some(hashes) = self.catalog_exception_hashes.get(&entry.id) {
                    self.active_exception_hashes.extend_from_slice(hashes);
                }
            }
        }
        for list in &self.custom_lists {
            if list.enabled {
                if let Some(hashes) = self.custom_list_exception_hashes.get(&list.url) {
                    self.active_exception_hashes.extend_from_slice(hashes);
                }
            }
        }
        self.active_exception_hashes.sort_unstable();
        self.active_exception_hashes.dedup();
        self.active_exception_hashes.shrink_to_fit();
    }

    pub fn active_rules_count(&self) -> usize {
        self.active_hashes.len()
    }

    /// Saves the compiled sorted active hash/tag/exception index to a single
    /// compact binary file (`filter_index.bin`) with a BLAKE3 integrity trailer.
    pub fn save_binary_index(&self, path: &Path) -> Result<()> {
        let active_len = u32::try_from(self.active_hashes.len())
            .map_err(|_| Error::Storage("Active filter index exceeds u32::MAX".into()))?;
        let exc_len = u32::try_from(self.active_exception_hashes.len())
            .map_err(|_| Error::Storage("Exception filter index exceeds u32::MAX".into()))?;
        if self.active_hashes.len() != self.active_tags.len() {
            return Err(Error::Storage(
                "Active filter hashes and tags length mismatch".into(),
            ));
        }

        let payload_len =
            16 + self.active_hashes.len() * 10 + self.active_exception_hashes.len() * 8;
        let mut buf = Vec::with_capacity(payload_len + 32);
        buf.extend_from_slice(FILTER_INDEX_MAGIC);
        buf.extend_from_slice(&FILTER_INDEX_VERSION.to_le_bytes());
        buf.extend_from_slice(&active_len.to_le_bytes());
        buf.extend_from_slice(&exc_len.to_le_bytes());
        for &h in &self.active_hashes {
            buf.extend_from_slice(&h.to_le_bytes());
        }
        for &t in &self.active_tags {
            buf.extend_from_slice(&t.to_le_bytes());
        }
        for &h in &self.active_exception_hashes {
            buf.extend_from_slice(&h.to_le_bytes());
        }
        let digest = hash_blake3(&buf);
        buf.extend_from_slice(&digest);

        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let pid = std::process::id();
        let tmp_name = format!(
            "{}.{}.{}.tmp",
            path.file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("filter_index.bin"),
            pid,
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        );
        let tmp_path = path.with_file_name(tmp_name);
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)?;
        file.write_all(&buf)?;
        file.sync_all()?;
        drop(file);
        if let Err(err) = fs::rename(&tmp_path, path) {
            // Windows fs::rename may fail if destination already exists; only remove & retry then.
            if err.kind() == std::io::ErrorKind::AlreadyExists
                || err.kind() == std::io::ErrorKind::PermissionDenied
            {
                let _ = fs::remove_file(path);
                if let Err(err2) = fs::rename(&tmp_path, path) {
                    let _ = fs::remove_file(&tmp_path);
                    return Err(Error::Io(err2));
                }
            } else {
                let _ = fs::remove_file(&tmp_path);
                return Err(Error::Io(err));
            }
        }
        Ok(())
    }

    /// Loads a compiled binary filter index (`filter_index.bin`) if present and
    /// cryptographically intact (BLAKE3 trailer verified). Returns `Ok(false)`
    /// if missing or corrupted so callers can trigger a clean rebuild.
    pub fn load_binary_index(&mut self, path: &Path) -> Result<bool> {
        const MAX_BINARY_INDEX_BYTES: u64 = 64 * 1024 * 1024;
        let meta = match fs::metadata(path) {
            Ok(m) => m,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(err) => return Err(Error::Io(err)),
        };
        if meta.len() > MAX_BINARY_INDEX_BYTES {
            return Ok(false);
        }
        let bytes = match fs::read(path) {
            Ok(b) => b,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(err) => return Err(Error::Io(err)),
        };
        if bytes.len() < 16 + 32 || &bytes[0..4] != FILTER_INDEX_MAGIC {
            return Ok(false);
        }
        let version = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
        if version != FILTER_INDEX_VERSION {
            return Ok(false);
        }
        let active_len = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]) as usize;
        let exc_len = u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]) as usize;

        let expected_payload = 16usize
            .checked_add(active_len.saturating_mul(10))
            .and_then(|v| v.checked_add(exc_len.saturating_mul(8)))
            .unwrap_or(usize::MAX);
        if bytes.len() != expected_payload.saturating_add(32) {
            return Ok(false);
        }

        let (payload, trailer) = bytes.split_at(expected_payload);
        if hash_blake3(payload).as_slice() != trailer {
            return Ok(false);
        }

        let mut offset = 16usize;
        let mut active_hashes = Vec::with_capacity(active_len);
        for _ in 0..active_len {
            let chunk: [u8; 8] = payload[offset..offset + 8]
                .try_into()
                .map_err(|_| Error::Storage("Corrupt binary filter hash".into()))?;
            active_hashes.push(u64::from_le_bytes(chunk));
            offset += 8;
        }
        let mut active_tags = Vec::with_capacity(active_len);
        for _ in 0..active_len {
            let chunk: [u8; 2] = payload[offset..offset + 2]
                .try_into()
                .map_err(|_| Error::Storage("Corrupt binary filter tag".into()))?;
            active_tags.push(u16::from_le_bytes(chunk));
            offset += 2;
        }
        let mut active_exception_hashes = Vec::with_capacity(exc_len);
        for _ in 0..exc_len {
            let chunk: [u8; 8] = payload[offset..offset + 8]
                .try_into()
                .map_err(|_| Error::Storage("Corrupt binary exception hash".into()))?;
            active_exception_hashes.push(u64::from_le_bytes(chunk));
            offset += 8;
        }

        self.active_hashes = active_hashes;
        self.active_tags = active_tags;
        self.active_exception_hashes = active_exception_hashes;
        Ok(true)
    }

    pub fn enabled_catalog_count(&self) -> usize {
        self.catalog.iter().filter(|entry| entry.enabled).count()
    }

    pub fn enabled_lists_count(&self) -> usize {
        self.enabled_catalog_count() + self.custom_lists.iter().filter(|l| l.enabled).count()
    }

    /// Synchronizes allowlist domains in either `replace` or `merge` mode.
    pub fn apply_allowlist_sync(
        &mut self,
        allowlist_domains: &[String],
        replace: bool,
    ) -> Result<()> {
        let mut validated = Vec::with_capacity(allowlist_domains.len());
        for raw in allowlist_domains {
            let cleaned = normalize_domain(raw);
            if cleaned.is_empty()
                || is_ignorable_host_entry(&cleaned)
                || !is_valid_host_domain(&cleaned)
            {
                return Err(Error::MalformedPayload(format!(
                    "Invalid allowlist domain in sync payload: {raw}"
                )));
            }
            validated.push(cleaned);
        }
        if replace {
            self.allowlist.clear();
        }
        for domain in validated {
            self.allowlist.insert(domain);
        }
        Ok(())
    }

    pub fn apply_config_sync(
        &mut self,
        filter_ids: &[u16],
        custom_urls: &[String],
        custom_domains: &[String],
        replace: bool,
    ) -> Result<()> {
        for &id in filter_ids {
            if !self.catalog.iter().any(|entry| entry.id == id) {
                return Err(Error::MalformedPayload(format!(
                    "Unknown filter catalog ID in sync payload: {id}"
                )));
            }
        }

        let mut validated_urls = Vec::with_capacity(custom_urls.len());
        let mut seen_urls = HashSet::with_capacity(custom_urls.len());
        for raw_url in custom_urls {
            let valid = validate_custom_filter_url(raw_url)?;
            if seen_urls.insert(valid.clone()) {
                validated_urls.push(valid);
            }
        }

        let mut validated_domains = Vec::with_capacity(custom_domains.len());
        let mut seen_domains = HashSet::with_capacity(custom_domains.len());
        for raw_domain in custom_domains {
            let cleaned = normalize_domain(raw_domain);
            if cleaned.is_empty()
                || is_ignorable_host_entry(&cleaned)
                || !is_valid_host_domain(&cleaned)
            {
                return Err(Error::MalformedPayload(format!(
                    "Invalid custom domain in sync payload: {raw_domain}"
                )));
            }
            if seen_domains.insert(cleaned.clone()) {
                validated_domains.push(cleaned);
            }
        }

        if replace {
            for entry in &mut self.catalog {
                entry.enabled = filter_ids.contains(&entry.id);
            }

            let retained_urls: HashSet<String> = validated_urls.iter().cloned().collect();
            let existing_counts: HashMap<String, usize> = self
                .custom_lists
                .iter()
                .map(|l| (l.url.clone(), l.rules_count))
                .collect();
            self.custom_list_hashes
                .retain(|url, _| retained_urls.contains(url));
            self.custom_list_exception_hashes
                .retain(|url, _| retained_urls.contains(url));

            self.custom_lists = validated_urls
                .into_iter()
                .map(|url| {
                    let cached_count = self.custom_list_hashes.get(&url).map_or(0, Vec::len);
                    let rules_count = if cached_count > 0 {
                        cached_count
                    } else {
                        existing_counts.get(&url).copied().unwrap_or(0)
                    };
                    CustomFilterList {
                        url,
                        enabled: true,
                        rules_count,
                    }
                })
                .collect();

            self.custom_domains = validated_domains
                .into_iter()
                .map(|domain| CustomDomainRule {
                    domain,
                    enabled: true,
                })
                .collect();
            self.manual_hosts_blocklist.clear();
        } else {
            for entry in &mut self.catalog {
                if filter_ids.contains(&entry.id) {
                    entry.enabled = true;
                }
            }

            for url in validated_urls {
                if let Some(existing) = self.custom_lists.iter_mut().find(|l| l.url == url) {
                    existing.enabled = true;
                } else {
                    self.custom_lists.push(CustomFilterList {
                        url,
                        enabled: true,
                        rules_count: 0,
                    });
                }
            }

            for domain in validated_domains {
                if let Some(existing) = self.custom_domains.iter_mut().find(|r| r.domain == domain)
                {
                    existing.enabled = true;
                } else {
                    self.custom_domains.push(CustomDomainRule {
                        domain,
                        enabled: true,
                    });
                }
            }
        }

        self.rebuild_active_blocklist();
        Ok(())
    }

    fn lookup_active_tag(&self, domain: &str) -> Option<u16> {
        let mut current = domain;
        let mut first_match: Option<u16> = None;
        loop {
            let hash = domain_hash64(current);
            if let Ok(idx) = self.active_hashes.binary_search(&hash) {
                let tag = self.active_tags[idx];
                if tag == TAG_CUSTOM_RULE {
                    return Some(TAG_CUSTOM_RULE);
                }
                if first_match.is_none() {
                    first_match = Some(tag);
                }
            }
            match current.find('.') {
                Some(dot_idx) if dot_idx + 1 < current.len() => {
                    current = &current[dot_idx + 1..];
                }
                _ => return first_match,
            }
        }
    }

    fn lookup_active_exception(&self, domain: &str) -> bool {
        if self.active_exception_hashes.is_empty() {
            return false;
        }
        let mut current = domain;
        loop {
            let hash = domain_hash64(current);
            if self.active_exception_hashes.binary_search(&hash).is_ok() {
                return true;
            }
            match current.find('.') {
                Some(dot_idx) if dot_idx + 1 < current.len() => {
                    current = &current[dot_idx + 1..];
                }
                _ => return false,
            }
        }
    }

    pub fn evaluate_with_tag(&self, query_domain: &str) -> (DnsVerdict, String) {
        let domain = normalize_domain(query_domain);
        if domain.is_empty() {
            return (DnsVerdict::Allow, "Allowed".to_string());
        }

        if matches_domain_or_parent(&domain, |candidate| self.allowlist.contains(candidate)) {
            return (DnsVerdict::Allow, "Allowed".to_string());
        }

        let Some(tag) = self.lookup_active_tag(&domain) else {
            return (DnsVerdict::Allow, "Allowed".to_string());
        };

        if tag != TAG_CUSTOM_RULE
            && (self.lookup_active_exception(&domain)
                || is_local_lan_domain(&domain)
                || is_essential_printer_or_driver_domain(&domain))
        {
            return (DnsVerdict::Allow, "Allowed".to_string());
        }

        match tag {
            TAG_CUSTOM_RULE => (
                DnsVerdict::Block("Blocked by custom domain rule"),
                "Custom Rule".to_string(),
            ),
            1..=99 => (
                DnsVerdict::Block("Blocked by filter catalog"),
                format!("REF #{tag}"),
            ),
            _ => (
                DnsVerdict::Block("Blocked by custom filter list"),
                "Custom List".to_string(),
            ),
        }
    }

    pub fn evaluate(&self, query_domain: &str) -> DnsVerdict {
        let domain = normalize_domain(query_domain);
        if domain.is_empty() {
            return DnsVerdict::Allow;
        }

        if matches_domain_or_parent(&domain, |candidate| self.allowlist.contains(candidate)) {
            return DnsVerdict::Allow;
        }

        if let Some(tag) = self.lookup_active_tag(&domain) {
            if tag != TAG_CUSTOM_RULE
                && (self.lookup_active_exception(&domain)
                    || is_local_lan_domain(&domain)
                    || is_essential_printer_or_driver_domain(&domain))
            {
                return DnsVerdict::Allow;
            }
            return DnsVerdict::Block("Blocked by DNS filter ruleset");
        }

        DnsVerdict::Allow
    }

    fn resolve_catalog_target(&self, trimmed: &str) -> Option<u16> {
        if let Some(entry) = self.catalog.iter().find(|entry| entry.url == trimmed) {
            return Some(entry.id);
        }
        parse_catalog_id_alias(trimmed)
            .filter(|id| self.catalog.iter().any(|entry| entry.id == *id))
    }

    /// Fetches a remote HTTPS filter list (`REF #2..#5` or a custom `https://` URL) with a short
    /// timeout and imports its rules. If offline or unreachable, preserves existing cached rules.
    pub fn fetch_and_import_url(&mut self, url_or_catalog_id: &str) -> Result<usize> {
        let trimmed = url_or_catalog_id.trim();
        let target_url = if let Some(catalog_id) = self.resolve_catalog_target(trimmed) {
            if catalog_id == 1 {
                return Ok(self
                    .catalog
                    .iter()
                    .find(|e| e.id == 1)
                    .map_or(0, |e| e.rules_count));
            }
            self.catalog
                .iter()
                .find(|e| e.id == catalog_id)
                .map(|e| e.url.clone())
                .ok_or_else(|| {
                    Error::MalformedPayload(format!("Unknown filter catalog ID: {catalog_id}"))
                })?
        } else {
            validate_custom_filter_url(trimmed)?
        };

        let content = fetch_https_filter_text(&target_url)?;
        self.import_url_rules(trimmed, &content)
    }
}

const PETER_LOWE_CATALOG_URL: &str =
    "https://pgl.yoyo.org/adservers/serverlist.php?hostformat=hosts&showintro=0&mimetype=plaintext";

pub fn fetch_https_filter_text(url: &str) -> Result<String> {
    let allow_query = url.trim().eq_ignore_ascii_case(PETER_LOWE_CATALOG_URL);
    let validated = validate_filter_url_internal(url, allow_query)?;

    // Resolve destination host and reject private/loopback/link-local targets before connecting
    let after_scheme = &validated["https://".len()..];
    let authority = after_scheme.split(['/', '?', '#']).next().unwrap_or("");
    let host_port = if authority.contains(':') && !authority.ends_with(']') {
        authority.to_string()
    } else {
        format!("{authority}:443")
    };
    if let Ok(addrs) = std::net::ToSocketAddrs::to_socket_addrs(&host_port) {
        for addr in addrs {
            if crate::net::LanRouteFilter::evaluate_destination(&addr.ip())
                == crate::net::RouteAction::DirectBypass
            {
                return Err(Error::MalformedPayload(
                    "Filter URL resolved to a private, loopback, or link-local IP address"
                        .to_string(),
                ));
            }
        }
    }

    let config = ureq::config::Config::builder()
        .timeout_global(Some(std::time::Duration::from_secs(4)))
        .max_redirects(0)
        .build();
    let agent = ureq::Agent::new_with_config(config);
    let mut response = agent
        .get(&validated)
        .header("User-Agent", "AdSinkDNS-DNS-Filter/0.2")
        .call()
        .map_err(|e| {
            Error::Network(format!(
                "HTTPS filter list fetch failed for {validated}: {e}"
            ))
        })?;
    let body = response.body_mut().read_to_string().map_err(|e| {
        Error::Network(format!(
            "Failed reading filter list body from {validated}: {e}"
        ))
    })?;
    Ok(body)
}

pub fn validate_custom_filter_url(raw: &str) -> Result<String> {
    validate_filter_url_internal(raw, false)
}

fn validate_filter_url_internal(raw: &str, allow_query: bool) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_CUSTOM_FILTER_URL_LEN {
        return Err(Error::MalformedPayload(
            "Custom filter URL must be between 1 and 2048 characters".to_string(),
        ));
    }

    if trimmed
        .chars()
        .any(|c| c.is_control() || c.is_whitespace() || is_bidi_control(c))
    {
        return Err(Error::MalformedPayload(
            "Custom filter URL contains forbidden whitespace, control, or Bidi characters"
                .to_string(),
        ));
    }

    if !allow_query && (trimmed.contains('?') || trimmed.contains('#')) {
        return Err(Error::MalformedPayload(
            "Custom filter URL cannot contain query parameters or fragments".to_string(),
        ));
    }

    if trimmed
        .as_bytes()
        .get(..8)
        .is_none_or(|prefix| !prefix.eq_ignore_ascii_case(b"https://"))
    {
        return Err(Error::MalformedPayload(
            "Custom filter URL must use https:// scheme".to_string(),
        ));
    }

    let after_scheme = &trimmed["https://".len()..];
    let authority = after_scheme.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return Err(Error::MalformedPayload(
            "Custom filter URL has invalid authority or forbidden userinfo".to_string(),
        ));
    }

    if !is_valid_url_authority(authority) {
        return Err(Error::MalformedPayload(
            "Custom filter URL has invalid host or port".to_string(),
        ));
    }

    // SSRF guard: reject loopback, private/RFC1918, link-local, CGNAT, ULA, and local hostnames
    let raw_host = if let Some(rest) = authority.strip_prefix('[') {
        rest.split(']').next().unwrap_or("")
    } else {
        authority.split(':').next().unwrap_or("")
    };
    let lower_host = raw_host.to_ascii_lowercase();
    if lower_host == "localhost"
        || lower_host.ends_with(".localhost")
        || lower_host.ends_with(".local")
        || lower_host.ends_with(".lan")
    {
        return Err(Error::MalformedPayload(
            "Custom filter URL cannot target local or loopback hosts".to_string(),
        ));
    }
    if let Ok(ip) = raw_host.parse::<std::net::IpAddr>() {
        if crate::net::LanRouteFilter::evaluate_destination(&ip)
            == crate::net::RouteAction::DirectBypass
        {
            return Err(Error::MalformedPayload(
                "Custom filter URL cannot target private, loopback, or link-local IP addresses"
                    .to_string(),
            ));
        }
    }

    Ok(trimmed.to_string())
}

fn is_valid_url_authority(authority: &str) -> bool {
    if let Some(rest) = authority.strip_prefix('[') {
        let Some((ip_part, port_part)) = rest.split_once(']') else {
            return false;
        };
        if Ipv6Addr::from_str(ip_part).is_err() {
            return false;
        }
        if port_part.is_empty() {
            return true;
        }
        let Some(port_str) = port_part.strip_prefix(':') else {
            return false;
        };
        return port_str.parse::<u16>().is_ok_and(|p| p != 0);
    }

    let (host, port_opt) = match authority.split_once(':') {
        Some((h, p)) => {
            if p.contains(':') {
                return false;
            }
            (h, Some(p))
        }
        None => (authority, None),
    };

    if let Some(port_str) = port_opt {
        if !port_str.parse::<u16>().is_ok_and(|p| p != 0) {
            return false;
        }
    }

    if host.is_empty() {
        return false;
    }

    if IpAddr::from_str(host).is_ok() {
        return true;
    }

    let lower = host.to_ascii_lowercase();
    !lower.starts_with('.') && !lower.ends_with('.') && is_valid_host_domain(&lower)
}

fn is_bidi_control(c: char) -> bool {
    matches!(
        c,
        '\u{202A}'..='\u{202E}'
            | '\u{2066}'..='\u{2069}'
            | '\u{200E}'
            | '\u{200F}'
            | '\u{061C}'
    )
}

fn parse_catalog_id_alias(raw: &str) -> Option<u16> {
    let trimmed = raw.trim();
    let upper = trimmed.to_ascii_uppercase();
    let num_str = if let Some(rest) = upper.strip_prefix("REF #") {
        rest.trim()
    } else if let Some(rest) = upper.strip_prefix("REF#") {
        rest.trim()
    } else if let Some(rest) = upper.strip_prefix('#') {
        rest.trim()
    } else {
        upper.as_str()
    };
    num_str.parse::<u16>().ok()
}

fn has_cosmetic_or_extended_marker(line: &str) -> bool {
    line.contains("##")
        || line.contains("#@#")
        || line.contains("#?#")
        || line.contains("#$#")
        || line.contains("#%#")
        || line.contains("$$")
        || line.contains("$@$")
}

fn parse_adblock_domain_rule(after_pipes: &str) -> Option<String> {
    let (candidate, remainder) = after_pipes.split_once('^')?;
    if candidate.contains(['/', '*', '?', '=', ':', '$', ' ', '#']) {
        return None;
    }
    if !is_supported_adblock_remainder(remainder) {
        return None;
    }
    let cleaned = normalize_domain(candidate);
    if !is_ignorable_host_entry(&cleaned) && is_valid_host_domain(&cleaned) {
        Some(cleaned)
    } else {
        None
    }
}

fn parse_filter_list_content(content: &str) -> ParsedFilterList {
    let mut blocked = HashSet::new();
    let mut exceptions = HashSet::new();

    for raw_line in content.lines() {
        let trimmed = raw_line
            .trim_end_matches(&['\r', '\n'][..])
            .trim_start_matches('\u{FEFF}')
            .trim();
        if trimmed.is_empty()
            || trimmed.starts_with('#')
            || trimmed.starts_with('!')
            || trimmed.starts_with('[')
        {
            continue;
        }

        if let Some(after_exc) = trimmed.strip_prefix("@@") {
            if let Some(after_pipes) = after_exc.strip_prefix("||") {
                if let Some(domain) = parse_adblock_domain_rule(after_pipes) {
                    exceptions.insert(domain);
                }
            }
            continue;
        }

        if has_cosmetic_or_extended_marker(trimmed) {
            continue;
        }

        if let Some(after_pipes) = trimmed.strip_prefix("||") {
            if let Some(domain) = parse_adblock_domain_rule(after_pipes) {
                blocked.insert(domain);
            }
            continue;
        }

        let mut raw_tokens = trimmed.split_ascii_whitespace();
        let Some(first) = raw_tokens.next() else {
            continue;
        };

        if let Ok(ip) = IpAddr::from_str(first) {
            if !ip.is_unspecified() && !ip.is_loopback() {
                continue;
            }
            let without_comment = trimmed.split('#').next().unwrap_or("").trim();
            for host_token in without_comment.split_ascii_whitespace().skip(1) {
                let cleaned = normalize_domain(host_token);
                if !is_ignorable_host_entry(&cleaned) && is_valid_host_domain(&cleaned) {
                    blocked.insert(cleaned);
                }
            }
        } else {
            if let Some(second) = raw_tokens.next() {
                if !second.starts_with('#') {
                    continue;
                }
            }
            if first.contains(['/', '*', '|', '^', '$', '@', '?', '=', ':', '~', ',', '#']) {
                continue;
            }
            let cleaned = normalize_domain(first);
            if !is_ignorable_host_entry(&cleaned) && is_valid_host_domain(&cleaned) {
                blocked.insert(cleaned);
            }
        }
    }

    ParsedFilterList {
        blocked,
        exceptions,
    }
}

fn is_supported_adblock_remainder(remainder: &str) -> bool {
    let trimmed = remainder.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with('!') {
        return true;
    }
    let Some(mods) = trimmed.strip_prefix('$') else {
        return false;
    };
    let mods_clean = mods
        .split('#')
        .next()
        .unwrap_or("")
        .split('!')
        .next()
        .unwrap_or("")
        .trim();
    if mods_clean.is_empty() {
        return false;
    }
    mods_clean.split(',').all(|modifier| {
        matches!(
            modifier.trim().to_ascii_lowercase().as_str(),
            "important" | "all"
        )
    })
}

fn matches_domain_or_parent(domain: &str, predicate: impl Fn(&str) -> bool) -> bool {
    let mut current: &str = domain;
    loop {
        if predicate(current) {
            return true;
        }
        match current.find('.') {
            Some(idx) if idx + 1 < current.len() => {
                current = &current[idx + 1..];
            }
            _ => break,
        }
    }
    false
}

fn normalize_domain(domain: &str) -> String {
    domain.trim().trim_end_matches('.').to_ascii_lowercase()
}

fn is_ignorable_host_entry(domain: &str) -> bool {
    matches!(
        domain,
        "" | "localhost"
            | "localhost.localdomain"
            | "local"
            | "broadcasthost"
            | "ip6-localhost"
            | "ip6-loopback"
    ) || IpAddr::from_str(domain).is_ok()
}

fn is_valid_host_domain(domain: &str) -> bool {
    if domain.is_empty() || domain.len() > 253 || !domain.contains('.') {
        return false;
    }
    domain.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
    })
}

impl Default for DnsFilterEngine {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_filter_subdomain_blocking_and_whitelist() {
        let mut filter = DnsFilterEngine::new();
        filter.add_block_rule("doubleclick.net");
        filter.add_block_rule("analytics.google.com");
        filter.add_allow_rule("safe.doubleclick.net");

        assert!(matches!(
            filter.evaluate("doubleclick.net"),
            DnsVerdict::Block(_)
        ));
        assert!(matches!(
            filter.evaluate("ad.doubleclick.net"),
            DnsVerdict::Block(_)
        ));
        assert!(matches!(
            filter.evaluate("tracker.deep.ad.doubleclick.net"),
            DnsVerdict::Block(_)
        ));

        // Whitelisted subdomain overrides block
        assert_eq!(filter.evaluate("safe.doubleclick.net"), DnsVerdict::Allow);
        assert_eq!(
            filter.evaluate("sub.safe.doubleclick.net"),
            DnsVerdict::Allow
        );

        // Unblocked domain
        assert_eq!(filter.evaluate("crates.io"), DnsVerdict::Allow);
    }

    #[test]
    fn test_load_hosts_file_and_rule_management() {
        let dir = tempfile::tempdir().expect("tempdir");
        let hosts_path = dir.path().join("hosts.txt");
        let content = "\u{FEFF}# comment\n\
            \n\
            127.0.0.1 localhost\n\
            ::1 ip6-localhost\n\
            0.0.0.0 tracker.example.com ad.example.org # inline comment\n\
            127.0.0.1 metrics.example.net.\n\
            192.168.1.10 router.lan\n\
            0.0.0.0 invalid..domain\n\
            0.0.0.0 0.0.0.0\n";
        std::fs::write(&hosts_path, content).expect("write hosts");

        let mut filter = DnsFilterEngine::new();
        let added = filter.load_hosts_file(&hosts_path).expect("load hosts");
        assert_eq!(added, 3);
        assert_eq!(
            filter.blocklist_rules(),
            vec![
                "ad.example.org".to_string(),
                "metrics.example.net".to_string(),
                "tracker.example.com".to_string(),
            ]
        );

        // Re-loading same file adds 0 new entries
        assert_eq!(filter.load_hosts_file(&hosts_path).expect("reload"), 0);

        // Allow rule + removal
        filter.add_allow_rule("safe.tracker.example.com");
        assert_eq!(
            filter.allowlist_rules(),
            vec!["safe.tracker.example.com".to_string()]
        );
        assert_eq!(
            filter.evaluate("safe.tracker.example.com"),
            DnsVerdict::Allow
        );
        assert!(filter.remove_allow_rule("safe.tracker.example.com"));
        assert!(matches!(
            filter.evaluate("safe.tracker.example.com"),
            DnsVerdict::Block(_)
        ));
        assert!(filter.remove_block_rule("tracker.example.com"));
        assert_eq!(filter.evaluate("tracker.example.com"), DnsVerdict::Allow);

        // Missing file returns Error::Io
        let missing = dir.path().join("does_not_exist.txt");
        assert!(filter.load_hosts_file(&missing).is_err());
    }

    #[test]
    fn test_load_hosts_file_tolerates_non_utf8_comments() {
        let dir = tempfile::tempdir().expect("tempdir");
        let hosts_path = dir.path().join("hosts_latin1.txt");
        let raw = b"# comment with latin1 \xe9 byte\n0.0.0.0 tracker.example\n";
        std::fs::write(&hosts_path, raw).expect("write hosts");

        let mut filter = DnsFilterEngine::new();
        let added = filter
            .load_hosts_file(&hosts_path)
            .expect("non-UTF-8 comment must not abort hosts load");
        assert_eq!(added, 1);
        assert!(matches!(
            filter.evaluate("tracker.example"),
            DnsVerdict::Block(_)
        ));
    }

    #[test]
    fn test_catalog_defaults_seed_blocking_and_toggle() {
        let mut filter = DnsFilterEngine::new();
        assert_eq!(filter.catalog_entries().len(), 14);
        assert_eq!(filter.enabled_catalog_count(), 4);
        assert_eq!(filter.enabled_lists_count(), 4);
        assert_eq!(filter.enabled_catalog_ids(), vec![1, 2, 3, 4]);
        assert!(filter.blocklist_rules().is_empty());

        let ref1 = &filter.catalog_entries()[0];
        assert_eq!(ref1.id, 1);
        assert_eq!(ref1.url, "builtin://adsinkdns-core");
        assert!(ref1.enabled);
        assert!(ref1.rules_count >= 25);
        assert!(!filter.catalog_entries()[4].enabled);

        let initial_rules = filter.active_rules_count();
        assert_eq!(initial_rules, ref1.rules_count);

        let (verdict, tag) = filter.evaluate_with_tag("googleads.g.doubleclick.net");
        assert!(matches!(verdict, DnsVerdict::Block(_)));
        assert_eq!(tag, "REF #1");

        filter
            .toggle_catalog_entry(1, false)
            .expect("disable ref 1");
        assert_eq!(filter.enabled_catalog_count(), 3);
        assert_eq!(filter.active_rules_count(), 0);
        assert_eq!(
            filter.evaluate_with_tag("googleads.g.doubleclick.net"),
            (DnsVerdict::Allow, "Allowed".to_string())
        );

        assert!(filter.toggle_catalog_entry(99, true).is_err());
    }

    #[test]
    fn test_validate_custom_filter_url_strict_https() {
        assert_eq!(
            validate_custom_filter_url("  https://adaway.org/hosts.txt  ").expect("valid https"),
            "https://adaway.org/hosts.txt"
        );
        assert!(validate_custom_filter_url("HTTPS://adaway.org/hosts.txt").is_ok());
        assert!(validate_custom_filter_url("https://[2606:4700:4700::1111]:8443/list.txt").is_ok());

        for bad in [
            "",
            "http://adaway.org/hosts.txt",
            "https://[::1]:8443/list.txt",
            "https://127.0.0.1/list.txt",
            "javascript:alert(1)",
            "file:///etc/passwd",
            "data:text/plain,evil",
            "intent://scan/#Intent",
            "https://user:pass@adaway.org/hosts.txt",
            "https://adaway.org/hosts list.txt",
            "https://adaway.org\n/hosts.txt",
            "https://\u{202E}adaway.org/hosts.txt",
            "https://",
            "https://adaway.org:0/hosts.txt",
        ] {
            assert!(
                validate_custom_filter_url(bad).is_err(),
                "expected rejection for {bad:?}"
            );
        }
    }

    #[test]
    fn test_import_url_rules_hosts_and_adblock_formats() {
        let mut filter = DnsFilterEngine::new();
        let content = "\u{FEFF}! Title: Test List\n\
            [Adblock Plus 2.0]\n\
            # hash comment\n\
            0.0.0.0 host-blocked.example\n\
            127.0.0.1 localhost\n\
            ::1 loopback-blocked.example\n\
            ||adblock-domain.example^\n\
            ||important-rule.example^$important\n\
            ||all-rule.example^$all\n\
            @@||exception-domain.example^\n\
            ||path-rule.example/ads.js^\n\
            ||wildcard*.example^\n\
            ||unsupported.example^$badfilter\n\
            plain-domain.example\n";

        let count = filter
            .import_url_rules("REF #2", content)
            .expect("import REF #2");
        assert_eq!(count, 6);

        for domain in [
            "host-blocked.example",
            "loopback-blocked.example",
            "adblock-domain.example",
            "important-rule.example",
            "all-rule.example",
            "plain-domain.example",
        ] {
            let (verdict, tag) = filter.evaluate_with_tag(domain);
            assert!(matches!(verdict, DnsVerdict::Block(_)), "missing {domain}");
            assert_eq!(tag, "REF #2");
        }

        for skipped in [
            "exception-domain.example",
            "path-rule.example",
            "unsupported.example",
        ] {
            assert_eq!(filter.evaluate(skipped), DnsVerdict::Allow);
        }

        // Importing to REF #5 (disabled by default) stores rules_count without blocking until enabled
        let count_5 = filter
            .import_url_rules("5", "||phish.bad.example^\n")
            .expect("import REF #5");
        assert_eq!(count_5, 1);
        assert_eq!(filter.catalog_entries()[4].rules_count, 1);
        assert_eq!(filter.evaluate("phish.bad.example"), DnsVerdict::Allow);
        filter.toggle_catalog_entry(5, true).expect("enable ref 5");
        assert_eq!(
            filter.evaluate_with_tag("sub.phish.bad.example").1,
            "REF #5"
        );
    }

    #[test]
    fn test_evaluate_with_tag_precedence_and_custom_list_toggles() {
        let mut filter = DnsFilterEngine::new();
        filter
            .import_url_rules(
                "https://lists.example.org/custom.txt",
                "||custom-only.example^\n||shared.example^\n",
            )
            .expect("import custom list");
        filter
            .import_url_rules("2", "||shared.example^\n")
            .expect("import ref 2");

        // REF #2 takes precedence over Custom List
        assert_eq!(filter.evaluate_with_tag("shared.example").1, "REF #2");
        assert_eq!(
            filter.evaluate_with_tag("sub.custom-only.example").1,
            "Custom List"
        );

        // Custom Rule takes precedence over REF #1..#5 and Custom List
        filter
            .add_custom_domain("shared.example")
            .expect("add custom rule");
        assert_eq!(filter.evaluate_with_tag("shared.example").1, "Custom Rule");

        // Allowlist overrides everything
        filter.add_allow_rule("safe.shared.example");
        assert_eq!(
            filter.evaluate_with_tag("safe.shared.example"),
            (DnsVerdict::Allow, "Allowed".to_string())
        );

        // Toggle custom rule & custom URL off/on
        assert!(filter.toggle_custom_domain("shared.example", false));
        assert_eq!(filter.evaluate_with_tag("shared.example").1, "REF #2");
        assert!(filter.toggle_custom_url("https://lists.example.org/custom.txt", false));
        assert_eq!(filter.evaluate("custom-only.example"), DnsVerdict::Allow);
        assert!(filter.remove_custom_url("https://lists.example.org/custom.txt"));
        assert!(!filter.remove_custom_url("https://lists.example.org/custom.txt"));
    }

    #[test]
    fn test_apply_config_sync_merge_replace_and_atomicity() {
        let mut filter = DnsFilterEngine::new();
        filter
            .add_custom_url("https://existing.example.org/list.txt")
            .expect("add url");
        filter
            .add_custom_domain("existing-rule.example")
            .expect("add domain");

        // Invalid input must be rejected atomically without mutating existing state
        let err = filter.apply_config_sync(
            &[5],
            &["http://insecure.example.org/list.txt".to_string()],
            &["valid-new.example".to_string()],
            true,
        );
        assert!(err.is_err());
        assert_eq!(filter.enabled_catalog_ids(), vec![1, 2, 3, 4]);
        assert_eq!(filter.custom_lists().len(), 1);
        assert_eq!(filter.custom_domains().len(), 1);

        // Merge mode preserves existing enabled items and adds new ones
        filter
            .apply_config_sync(
                &[5],
                &["https://merged.example.org/list.txt".to_string()],
                &["merged-rule.example".to_string()],
                false,
            )
            .expect("merge sync");
        assert_eq!(filter.enabled_catalog_ids(), vec![1, 2, 3, 4, 5]);
        assert_eq!(filter.custom_lists().len(), 2);
        assert_eq!(filter.custom_domains().len(), 2);

        // Replace mode replaces catalog toggles, custom URLs, and custom domains
        filter
            .apply_config_sync(
                &[1, 3],
                &["https://replaced.example.org/list.txt".to_string()],
                &["replaced-rule.example".to_string()],
                true,
            )
            .expect("replace sync");
        assert_eq!(filter.enabled_catalog_ids(), vec![1, 3]);
        assert_eq!(filter.custom_lists().len(), 1);
        assert_eq!(
            filter.custom_lists()[0].url,
            "https://replaced.example.org/list.txt"
        );
        assert_eq!(filter.custom_domains().len(), 1);
        assert_eq!(filter.custom_domains()[0].domain, "replaced-rule.example");
        assert_eq!(filter.evaluate("existing-rule.example"), DnsVerdict::Allow);
    }

    #[test]
    fn test_cosmetic_rules_and_single_label_tokens_never_cause_false_positives() {
        let mut filter = DnsFilterEngine::new();
        let content = "\
            youtube.com##.ytd-ad-slot-renderer\n\
            google.com#@#.ad-banner\n\
            amazon.com#?#.s-sponsored-info-icon\n\
            reddit.com#$#.promotedlink { display: none; }\n\
            example.com,other.org##.cookie-banner\n\
            news.example.net#%#//scriptlet('abort-on-property-read', 'ads')\n\
            site.example.org$$script[data-ad]\n\
            site2.example.org$@$script\n\
            com\n\
            fr\n\
            pixel.\n\
            0.0.0.0 com\n\
            0.0.0.0 localhost\n\
            ||real-ad.example^\n";

        let count = filter
            .import_url_rules("REF #2", content)
            .expect("import REF #2");
        assert_eq!(count, 1);

        for safe in [
            "youtube.com",
            "www.youtube.com",
            "google.com",
            "www.google.com",
            "amazon.com",
            "reddit.com",
            "example.com",
            "other.org",
            "news.example.net",
            "site.example.org",
            "site2.example.org",
            "github.com",
            "lemonde.fr",
            "pixel",
        ] {
            assert_eq!(
                filter.evaluate(safe),
                DnsVerdict::Allow,
                "false positive on {safe}"
            );
        }

        assert!(matches!(
            filter.evaluate("real-ad.example"),
            DnsVerdict::Block(_)
        ));
    }

    #[test]
    fn test_adblock_exception_rules_override_list_blocks_but_not_custom_rules() {
        let mut filter = DnsFilterEngine::new();
        let content = "\
            ||parent.example^\n\
            @@||safe.parent.example^\n\
            @@||allowed-custom.example^\n";

        let (blocked, exceptions) = filter
            .import_url_rules_returning_parsed("REF #4", content)
            .expect("import REF #4");
        assert_eq!(blocked.len(), 1);
        assert_eq!(exceptions.len(), 2);

        assert!(matches!(
            filter.evaluate("parent.example"),
            DnsVerdict::Block(_)
        ));
        assert!(matches!(
            filter.evaluate("tracker.parent.example"),
            DnsVerdict::Block(_)
        ));
        assert_eq!(filter.evaluate("safe.parent.example"), DnsVerdict::Allow);
        assert_eq!(
            filter.evaluate("sub.safe.parent.example"),
            DnsVerdict::Allow
        );
        assert_eq!(
            filter.evaluate_with_tag("safe.parent.example"),
            (DnsVerdict::Allow, "Allowed".to_string())
        );

        // Explicit user Custom Rule must still override list @@ exceptions
        filter
            .add_custom_domain("safe.parent.example")
            .expect("add custom domain");
        let (verdict, tag) = filter.evaluate_with_tag("safe.parent.example");
        assert!(matches!(verdict, DnsVerdict::Block(_)));
        assert_eq!(tag, "Custom Rule");
    }

    #[test]
    fn test_local_lan_and_printer_domains_are_never_blocked() {
        let mut filter = DnsFilterEngine::new();
        filter
            .import_url_rules_returning_parsed("REF #4", "||hp47cf6c.local^\n||printer.lan^\n")
            .expect("import local rules into REF #4");

        for local_name in [
            "HP47CF6C",
            "hp47cf6c.local",
            "printer.lan",
            "myprinter.home.arpa",
            "10.128.168.192.in-addr.arpa",
            "_ipp._tcp.local",
        ] {
            assert!(
                is_local_lan_domain(local_name),
                "expected '{local_name}' to be classified as local LAN"
            );
            assert_eq!(filter.evaluate(local_name), DnsVerdict::Allow);
        }
        assert!(!is_local_lan_domain("ads.google.com"));
    }

    #[test]
    fn test_essential_printer_and_windows_driver_domains_protected_from_catalog_blocks() {
        let mut filter = DnsFilterEngine::new();
        let aggressive_list = "\
            ||hpsmart.com^\n\
            ||authz.wpp.api.hp.com^\n\
            ||download.windowsupdate.com^\n\
            ||dl.delivery.mp.microsoft.com^\n\
            ||tracker.bad-ad.example^\n";
        filter
            .import_url_rules_returning_parsed("REF #4", aggressive_list)
            .expect("import aggressive list");

        for safe_domain in [
            "hpsmart.com",
            "directory.hpsmart.com",
            "authz.wpp.api.hp.com",
            "download.windowsupdate.com",
            "dl.delivery.mp.microsoft.com",
        ] {
            assert_eq!(
                filter.evaluate(safe_domain),
                DnsVerdict::Allow,
                "essential printer/driver domain '{safe_domain}' must not be blocked by catalog"
            );
        }
        assert!(matches!(
            filter.evaluate("tracker.bad-ad.example"),
            DnsVerdict::Block(_)
        ));
    }

    #[test]
    fn test_filter_reimport_replaces_stale_rules_and_preserves_custom_domains() {
        let mut filter = DnsFilterEngine::new();
        filter
            .add_custom_domain("keep-custom.example")
            .expect("add custom domain");

        let v1_list = "||old-tracker.example^\n||shared-ad.example^\n";
        filter
            .import_url_rules_returning_parsed("REF #2", v1_list)
            .expect("import v1");
        assert!(matches!(
            filter.evaluate("old-tracker.example"),
            DnsVerdict::Block(_)
        ));

        // Simulate list refresh with updated upstream content
        let v2_list = "||new-tracker.example^\n||shared-ad.example^\n";
        let (blocked, _) = filter
            .import_url_rules_returning_parsed("REF #2", v2_list)
            .expect("import v2");
        assert_eq!(blocked.len(), 2);
        assert_eq!(
            filter.evaluate("old-tracker.example"),
            DnsVerdict::Allow,
            "removed domain must stop blocking after list refresh"
        );
        assert!(matches!(
            filter.evaluate("new-tracker.example"),
            DnsVerdict::Block(_)
        ));
        assert!(matches!(
            filter.evaluate("keep-custom.example"),
            DnsVerdict::Block(_)
        ));
    }

    #[test]
    fn test_filter_disabled_catalog_entries_never_block_queries() {
        let mut filter = DnsFilterEngine::new();
        filter
            .import_url_rules_returning_parsed("REF #2", "||only-ref2.example^\n")
            .expect("import REF #2");
        filter
            .import_url_rules_returning_parsed("REF #3", "||only-ref3.example^\n")
            .expect("import REF #3");

        filter
            .toggle_catalog_entry(2, false)
            .expect("disable REF #2");
        assert_eq!(filter.evaluate("only-ref2.example"), DnsVerdict::Allow);
        assert!(matches!(
            filter.evaluate("only-ref3.example"),
            DnsVerdict::Block(_)
        ));
    }
}
