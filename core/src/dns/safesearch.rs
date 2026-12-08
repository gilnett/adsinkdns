use std::net::Ipv4Addr;

pub struct SafeSearchEngine;

impl SafeSearchEngine {
    /// Inspects the requested domain and returns the canonical SafeSearch VIP if matched.
    /// Standard SafeSearch only rewrites search engines (Google, Bing, DuckDuckGo).
    pub fn rewrite_domain(domain: &str) -> Option<(&'static str, Ipv4Addr)> {
        Self::rewrite_domain_with_extended(domain, false)
    }

    /// Inspects the requested domain, optionally including non-search apps and platforms
    /// (such as YouTube Restricted Mode) when `extended_safesearch` is enabled.
    pub fn rewrite_domain_with_extended(
        domain: &str,
        extended_safesearch: bool,
    ) -> Option<(&'static str, Ipv4Addr)> {
        let domain_lower = domain.trim_end_matches('.').to_ascii_lowercase();

        // Google SafeSearch VIP
        if is_google_search_domain(&domain_lower) {
            return Some((
                "forcesafesearch.google.com",
                Ipv4Addr::new(216, 239, 38, 120),
            ));
        }

        // Bing Strict SafeSearch VIP
        if domain_lower == "bing.com" || domain_lower == "www.bing.com" {
            return Some(("strict.bing.com", Ipv4Addr::new(204, 79, 197, 220)));
        }

        // DuckDuckGo SafeSearch VIP
        if domain_lower == "duckduckgo.com" || domain_lower == "www.duckduckgo.com" {
            return Some(("safe.duckduckgo.com", Ipv4Addr::new(52, 142, 124, 215)));
        }

        if extended_safesearch {
            return Self::rewrite_app_platform_domain(&domain_lower);
        }

        None
    }

    /// Rewrites non-search app and platform domains when Extended SafeSearch is enabled.
    pub fn rewrite_app_platform_domain(domain_lower: &str) -> Option<(&'static str, Ipv4Addr)> {
        if domain_lower == "youtube.com"
            || domain_lower == "www.youtube.com"
            || domain_lower == "m.youtube.com"
            || domain_lower == "youtubei.googleapis.com"
        {
            return Some(("restrict.youtube.com", Ipv4Addr::new(216, 239, 38, 119)));
        }
        None
    }
}

fn is_google_search_domain(domain_lower: &str) -> bool {
    let host = domain_lower.strip_prefix("www.").unwrap_or(domain_lower);
    let Some(suffix) = host.strip_prefix("google.") else {
        return false;
    };
    if suffix == "com" || suffix == "cat" {
        return true;
    }
    if suffix.len() == 2 && suffix.bytes().all(|b| b.is_ascii_lowercase()) {
        return true;
    }
    if let Some((prefix, cc)) = suffix.split_once('.') {
        return matches!(prefix, "co" | "com" | "ne")
            && cc.len() == 2
            && cc.bytes().all(|b| b.is_ascii_lowercase());
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_safesearch_rewrites() {
        assert!(SafeSearchEngine::rewrite_domain("www.google.fr").is_some());
        assert!(SafeSearchEngine::rewrite_domain("google.com").is_some());
        assert!(SafeSearchEngine::rewrite_domain("google.co.uk").is_some());
        assert!(SafeSearchEngine::rewrite_domain("www.google.co.uk").is_some());
        assert!(SafeSearchEngine::rewrite_domain("www.google.com.au").is_some());
        assert!(SafeSearchEngine::rewrite_domain("www.bing.com").is_some());
        assert!(SafeSearchEngine::rewrite_domain("duckduckgo.com").is_some());
        assert!(SafeSearchEngine::rewrite_domain("github.com").is_none());
        assert_eq!(
            SafeSearchEngine::rewrite_domain("google.evil-phish.com"),
            None
        );
        assert_eq!(
            SafeSearchEngine::rewrite_domain("www.google.com.attacker.org"),
            None
        );
    }

    #[test]
    fn test_standard_safesearch_does_not_restrict_youtube() {
        for yt in [
            "youtube.com",
            "www.youtube.com",
            "m.youtube.com",
            "youtubei.googleapis.com",
        ] {
            assert_eq!(
                SafeSearchEngine::rewrite_domain(yt),
                None,
                "standard SafeSearch must not force restricted mode on {yt}"
            );
            assert!(
                SafeSearchEngine::rewrite_domain_with_extended(yt, true).is_some(),
                "extended SafeSearch must enforce restricted mode on {yt}"
            );
        }
    }
}
