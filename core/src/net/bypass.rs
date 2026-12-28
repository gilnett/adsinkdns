use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RouteAction {
    DirectBypass,
    InterceptAndFilter,
}

pub struct LanRouteFilter;

impl LanRouteFilter {
    pub fn evaluate_destination(dest: &IpAddr) -> RouteAction {
        match dest {
            IpAddr::V4(ipv4) => {
                let octets = ipv4.octets();
                let is_cgnat = octets[0] == 100 && (64..=127).contains(&octets[1]);
                let is_reserved = octets[0] >= 240;
                if Self::is_rfc1918_private(ipv4)
                    || ipv4.is_loopback()
                    || ipv4.is_link_local()
                    || ipv4.is_multicast()
                    || ipv4.is_broadcast()
                    || ipv4.is_unspecified()
                    || is_cgnat
                    || is_reserved
                {
                    RouteAction::DirectBypass
                } else {
                    RouteAction::InterceptAndFilter
                }
            }
            IpAddr::V6(ipv6) => {
                if let Some(mapped) = ipv6.to_ipv4_mapped() {
                    return Self::evaluate_destination(&IpAddr::V4(mapped));
                }
                if ipv6.is_loopback()
                    || ipv6.is_multicast()
                    || ipv6.is_unspecified()
                    || Self::is_ipv6_link_local(ipv6)
                    || Self::is_ipv6_unique_local(ipv6)
                {
                    RouteAction::DirectBypass
                } else {
                    RouteAction::InterceptAndFilter
                }
            }
        }
    }

    #[inline]
    pub fn is_rfc1918_private(ipv4: &Ipv4Addr) -> bool {
        let octets = ipv4.octets();
        // 10.0.0.0/8
        if octets[0] == 10 {
            return true;
        }
        // 172.16.0.0/12 -> 172.16.0.0 to 172.31.255.255
        if octets[0] == 172 && (16..=31).contains(&octets[1]) {
            return true;
        }
        // 192.168.0.0/16
        if octets[0] == 192 && octets[1] == 168 {
            return true;
        }
        false
    }

    #[inline]
    pub fn is_ipv6_link_local(ipv6: &Ipv6Addr) -> bool {
        // fe80::/10
        let segments = ipv6.segments();
        (segments[0] & 0xffc0) == 0xfe80
    }

    #[inline]
    pub fn is_ipv6_unique_local(ipv6: &Ipv6Addr) -> bool {
        // fc00::/7 (ULA - Unique Local Address)
        let segments = ipv6.segments();
        (segments[0] & 0xfe00) == 0xfc00
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_lan_route_filter_rfc1918() {
        let ip_home_router: IpAddr = "192.168.1.1".parse().expect("valid ip");
        let ip_corporate_nas: IpAddr = "10.200.5.12".parse().expect("valid ip");
        let ip_docker: IpAddr = "172.20.0.2".parse().expect("valid ip");
        let ip_loopback: IpAddr = "127.0.0.1".parse().expect("valid ip");
        let ip_external: IpAddr = "1.1.1.1".parse().expect("valid ip");
        let ip_tracker: IpAddr = "142.250.190.46".parse().expect("valid ip");

        assert_eq!(
            LanRouteFilter::evaluate_destination(&ip_home_router),
            RouteAction::DirectBypass
        );
        assert_eq!(
            LanRouteFilter::evaluate_destination(&ip_corporate_nas),
            RouteAction::DirectBypass
        );
        assert_eq!(
            LanRouteFilter::evaluate_destination(&ip_docker),
            RouteAction::DirectBypass
        );
        assert_eq!(
            LanRouteFilter::evaluate_destination(&ip_loopback),
            RouteAction::DirectBypass
        );

        assert_eq!(
            LanRouteFilter::evaluate_destination(&ip_external),
            RouteAction::InterceptAndFilter
        );
        assert_eq!(
            LanRouteFilter::evaluate_destination(&ip_tracker),
            RouteAction::InterceptAndFilter
        );
    }
}
