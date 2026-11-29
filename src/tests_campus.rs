#![forbid(unsafe_code)]

use super::{
    CORE_DOMAINS, CampusNetworkDiagnostic, DomainDiagnostic, Ipv4Diagnostic, SURGE_BYPASS,
    has_public_ipv6_default_route, has_supplemental_dns, parse_system_proxy,
};
use crate::tunnel_actor::parse_ifconfig_campus_utun;

#[test]
fn recognizes_both_halves_of_the_new_campus_address_pool_and_its_peer() {
    for (vip, peer) in [
        ("10.6.2.4", "10.6.0.1"),
        ("10.7.255.254", "10.7.0.1"),
        ("10.8.2.4", "10.6.0.1"),
    ] {
        let interfaces = format!("utun5: flags=8051\n\tinet {vip} --> {peer} netmask 0xffffffff");
        let notice = parse_ifconfig_campus_utun(&interfaces).unwrap();
        assert_eq!(notice.interface, "utun5");
        assert_eq!(notice.virtual_ipv4, vip);
    }
    for vip in ["10.5.255.254", "10.8.0.1"] {
        let interfaces = format!("utun5: flags=8051\n\tinet {vip} --> 10.8.0.2");
        assert!(parse_ifconfig_campus_utun(&interfaces).is_none());
    }
}

#[test]
fn supplemental_dns_matches_domain_and_server_in_the_same_unscoped_resolver() {
    let unrelated = "resolver #1\n  domain : example.org\n  nameserver[0] : 192.168.247.6\n";
    let wrong_server = "resolver #2\n  domain : szu.edu.cn\n  nameserver[0] : 198.18.0.2\n";
    let scoped_only = "DNS configuration (for scoped queries)\n\
        resolver #1\n  domain : szu.edu.cn\n  nameserver[0] : 192.168.247.6";
    assert!(!has_supplemental_dns(&format!(
        "{unrelated}{wrong_server}{scoped_only}"
    )));
    for server in ["192.168.247.6", "210.39.0.33"] {
        let supplemental =
            format!("resolver #3\n  domain : SZU.EDU.CN.\n  nameserver[0] : {server}\n");
        assert!(has_supplemental_dns(&format!(
            "{unrelated}{wrong_server}{supplemental}"
        )));
    }
}

#[test]
fn system_proxy_reads_global_protocol_flags_and_campus_exceptions() {
    let config = "<dictionary> {
        ExceptionsList : <array> {
            0 : localhost
            1 : *.szu.edu.cn
        }
        HTTPEnable : 1
        HTTPSEnable : 0
        SOCKSEnable : 1
        ProxyAutoConfigEnable : 1
        __SCOPED__ : <dictionary> {
            en0 : <dictionary> {
                HTTPEnable : 0
                HTTPSEnable : 1
            }
        }
    }";
    let proxy = parse_system_proxy(config);
    assert!(proxy.http_enabled && proxy.socks_enabled && proxy.pac_enabled);
    assert!(!proxy.https_enabled);
    assert!(proxy.campus_excluded);
    assert!(
        !parse_system_proxy(&config.replace("*.szu.edu.cn", "*.szu.edu.cn.example"))
            .campus_excluded
    );
}

#[test]
fn ipv6_default_route_accounts_for_a_link_local_router_on_a_public_interface() {
    let routes = "default fe80::1%en0 UGcg en0\ndefault fd12::1 UGc utun1";
    let local =
        "en0: flags=8863\n\tinet6 fe80::2%en0\n\tinet6 fd12::2\nutun1: flags=8051\n\tinet6 fc00::5";
    assert!(!has_public_ipv6_default_route(routes, local));
    let public = "en0: flags=8863\n\tinet6 2001:db8::2 prefixlen 64";
    assert!(has_public_ipv6_default_route(routes, public));
    assert!(!has_public_ipv6_default_route(
        "2001:db8::/64 fe80::1%en0 UC en0",
        public
    ));
    assert!(!has_public_ipv6_default_route(
        "default fe80::1%en0 UGR en0",
        public
    ));
}

#[test]
fn reports_network_risks_and_only_hints_at_browser_trust_when_checks_pass() {
    let active_utun = "utun5";
    let domains: Vec<_> = CORE_DOMAINS
        .into_iter()
        .map(|domain| DomainDiagnostic {
            domain,
            ipv4: vec![Ipv4Diagnostic::new(
                "210.39.0.33".parse().unwrap(),
                Some("interface: utun5"),
                Some(active_utun),
            )],
            ipv6: Vec::new(),
        })
        .collect();
    let clean = CampusNetworkDiagnostic {
        active_utun: Some(active_utun.to_string()),
        domains,
        supplemental_dns: Some(true),
        system_proxy: Some(parse_system_proxy("<dictionary> {\nHTTPEnable : 0\n}")),
        env_proxy_variables: Vec::new(),
        public_ipv6_default_route: Some(false),
        ipv6_bypass_risk: false,
        network_ok: false,
        warnings: Vec::new(),
        hints: Vec::new(),
        proxy_bypass_snippet: SURGE_BYPASS,
    };
    let mut risk = clean.assess();
    assert!(risk.network_ok);
    assert!(
        risk.to_json()["hints"][0]
            .as_str()
            .unwrap()
            .contains("MULTIFACTOR_BROWSER_FINGERPRINT")
    );
    risk.hints.clear();
    risk.domains[0].ipv4 = ["198.18.0.0", "198.19.255.255", "198.20.0.0"]
        .into_iter()
        .map(|ip| {
            Ipv4Diagnostic::new(
                ip.parse().unwrap(),
                Some("interface: utun9"),
                Some(active_utun),
            )
        })
        .collect();
    risk.domains[0].ipv6.push("2001:db8::9".parse().unwrap());
    risk.public_ipv6_default_route = Some(true);
    risk.env_proxy_variables.push("HTTPS_PROXY");
    let diagnosis = risk.assess().to_json();
    assert_eq!(diagnosis["network_ok"], false);
    assert_eq!(diagnosis["ipv6_bypass_risk"], true);
    assert_eq!(
        diagnosis["domains"][0]["ipv4"][0]["route_interface"],
        "utun9"
    );
    assert_eq!(diagnosis["domains"][0]["ipv4"][0]["via_active_utun"], false);
    assert_eq!(diagnosis["domains"][0]["ipv4"][0]["fake_ip"], true);
    assert_eq!(diagnosis["domains"][0]["ipv4"][1]["fake_ip"], true);
    assert_eq!(diagnosis["domains"][0]["ipv4"][2]["fake_ip"], false);
    assert!(
        !diagnosis["hints"][0]
            .as_str()
            .unwrap()
            .contains("MULTIFACTOR_BROWSER_FINGERPRINT")
    );
}
