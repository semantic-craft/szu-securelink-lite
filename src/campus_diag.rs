#![forbid(unsafe_code)]

use crate::tunnel_actor::parse_ifconfig_campus_utun;
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, ToSocketAddrs};
use std::process::Command;

const CORE_DOMAINS: [&str; 4] = [
    "ehall.szu.edu.cn",
    "authserver.szu.edu.cn",
    "www1.szu.edu.cn",
    "cwpt.szu.edu.cn",
];
const PROXY_VARIABLES: [(&str, &str); 3] = [
    ("HTTP_PROXY", "http_proxy"),
    ("HTTPS_PROXY", "https_proxy"),
    ("ALL_PROXY", "all_proxy"),
];
const SURGE_BYPASS: &str = "\
[General]
skip-proxy = ..., *.szu.edu.cn
always-real-ip = ..., *.szu.edu.cn
tun-excluded-routes = ..., 210.39.0.0/16

[Rule]
DOMAIN-SUFFIX,szu.edu.cn,DIRECT";

#[derive(Debug)]
pub struct CampusNetworkDiagnostic {
    pub active_utun: Option<String>,
    pub domains: Vec<DomainDiagnostic>,
    pub supplemental_dns: Option<bool>,
    pub system_proxy: Option<SystemProxy>,
    pub env_proxy_variables: Vec<&'static str>,
    pub public_ipv6_default_route: Option<bool>,
    pub ipv6_bypass_risk: bool,
    pub network_ok: bool,
    pub warnings: Vec<String>,
    pub hints: Vec<&'static str>,
    pub proxy_bypass_snippet: &'static str,
}

#[derive(Debug)]
pub struct DomainDiagnostic {
    pub domain: &'static str,
    pub ipv4: Vec<Ipv4Diagnostic>,
    pub ipv6: Vec<Ipv6Addr>,
}

#[derive(Debug)]
pub struct Ipv4Diagnostic {
    pub address: Ipv4Addr,
    pub fake_ip: bool,
    pub route_interface: Option<String>,
    pub via_active_utun: bool,
}

impl Ipv4Diagnostic {
    fn new(address: Ipv4Addr, route: Option<&str>, active_utun: Option<&str>) -> Self {
        let route_interface = route.and_then(|output| {
            fields(output).find_map(|(key, value)| (key == "interface").then_some(value))
        });
        let fake_ip = matches!(address.octets(), [198, 18 | 19, ..]);
        Self {
            address,
            fake_ip,
            route_interface: route_interface.map(str::to_owned),
            via_active_utun: active_utun.is_some() && route_interface == active_utun,
        }
    }
}

#[derive(Debug, Default)]
pub struct SystemProxy {
    pub http_enabled: bool,
    pub https_enabled: bool,
    pub socks_enabled: bool,
    pub pac_enabled: bool,
    pub campus_excluded: bool,
}

fn fields(text: &str) -> impl Iterator<Item = (&str, &str)> {
    text.lines()
        .filter_map(|line| line.split_once(':'))
        .map(|(key, value)| (key.trim(), value.trim()))
}

fn has_supplemental_dns(text: &str) -> bool {
    let unscoped = text.split("DNS configuration (for ").next().unwrap_or(text);
    unscoped.split("resolver #").any(|resolver| {
        let campus_domain = fields(resolver).any(|(key, value)| {
            key == "domain"
                && value
                    .trim_end_matches('.')
                    .eq_ignore_ascii_case("szu.edu.cn")
        });
        campus_domain
            && fields(resolver).any(|(key, value)| {
                key.starts_with("nameserver[") && matches!(value, "192.168.247.6" | "210.39.0.33")
            })
    })
}

fn parse_system_proxy(text: &str) -> SystemProxy {
    let mut proxy = SystemProxy::default();
    let mut depth: usize = 0;
    let mut exclusions = false;
    for line in text.lines().map(str::trim) {
        if line == "}" {
            depth = depth.saturating_sub(1);
            if depth == 1 {
                exclusions = false;
            }
            continue;
        }
        if let Some((key, value)) = line.split_once(':') {
            let (key, value) = (key.trim(), value.trim());
            if depth == 1 {
                match key {
                    "HTTPEnable" => proxy.http_enabled = value == "1",
                    "HTTPSEnable" => proxy.https_enabled = value == "1",
                    "SOCKSEnable" => proxy.socks_enabled = value == "1",
                    "ProxyAutoConfigEnable" => proxy.pac_enabled = value == "1",
                    "ExceptionsList" => exclusions = value == "<array> {",
                    _ => {}
                }
            }
            if depth == 2 && exclusions && key.parse::<usize>().is_ok() {
                proxy.campus_excluded |= value == "*"
                    || value
                        .trim_end_matches('.')
                        .eq_ignore_ascii_case("*.szu.edu.cn");
            }
        }
        if line.ends_with('{') {
            depth += 1;
        }
    }
    proxy
}

fn global_ipv6(address: &str) -> bool {
    let address = address.split('%').next().unwrap_or(address);
    address
        .parse::<Ipv6Addr>()
        .is_ok_and(|ip| ip.segments()[0] & 0xe000 == 0x2000)
}

fn has_public_ipv6_default_route(routes: &str, interfaces: &str) -> bool {
    let mut iface = "";
    let mut public_interfaces = BTreeSet::new();
    for line in interfaces.lines() {
        if !line.starts_with([' ', '\t']) {
            iface = line.split(':').next().unwrap_or("");
        } else {
            let mut parts = line.split_whitespace();
            if parts.next() == Some("inet6") && parts.next().is_some_and(global_ipv6) {
                public_interfaces.insert(iface);
            }
        }
    }
    routes.lines().any(|line| {
        let fields: Vec<_> = line.split_whitespace().take(4).collect();
        matches!(fields.as_slice(), ["default" | "::/0", gateway, flags, interface]
            if flags.contains('U') && !flags.contains(['B', 'R'])
                && (global_ipv6(gateway) || public_interfaces.contains(interface)))
    })
}

impl CampusNetworkDiagnostic {
    #[must_use]
    pub fn collect() -> Self {
        let interfaces = output("/sbin/ifconfig", &["-au"]);
        let active_utun = interfaces
            .as_deref()
            .and_then(parse_ifconfig_campus_utun)
            .map(|notice| notice.interface);
        let domains = CORE_DOMAINS
            .iter()
            .map(|&domain| {
                let addresses: BTreeSet<_> = (domain, 0)
                    .to_socket_addrs()
                    .into_iter()
                    .flatten()
                    .map(|address| address.ip())
                    .collect();
                let mut result = DomainDiagnostic {
                    domain,
                    ipv4: Vec::new(),
                    ipv6: Vec::new(),
                };
                for address in addresses {
                    match address {
                        IpAddr::V4(ip) => {
                            let route = output("/sbin/route", &["-n", "get", &ip.to_string()]);
                            result.ipv4.push(Ipv4Diagnostic::new(
                                ip,
                                route.as_deref(),
                                active_utun.as_deref(),
                            ));
                        }
                        IpAddr::V6(ip) => result.ipv6.push(ip),
                    }
                }
                result
            })
            .collect();
        let supplemental_dns = output("/usr/sbin/scutil", &["--dns"])
            .as_deref()
            .map(has_supplemental_dns);
        let system_proxy = output("/usr/sbin/scutil", &["--proxy"])
            .as_deref()
            .map(parse_system_proxy);
        let env_proxy_variables = PROXY_VARIABLES
            .into_iter()
            .filter_map(|(upper, lower)| {
                [upper, lower]
                    .into_iter()
                    .any(|name| std::env::var_os(name).is_some_and(|value| !value.is_empty()))
                    .then_some(upper)
            })
            .collect();
        let public_ipv6_default_route = output("/usr/sbin/netstat", &["-rn", "-f", "inet6"])
            .as_deref()
            .zip(interfaces.as_deref())
            .map(|(routes, interfaces)| has_public_ipv6_default_route(routes, interfaces));
        Self {
            active_utun,
            domains,
            supplemental_dns,
            system_proxy,
            env_proxy_variables,
            public_ipv6_default_route,
            ipv6_bypass_risk: false,
            network_ok: false,
            warnings: Vec::new(),
            hints: Vec::new(),
            proxy_bypass_snippet: SURGE_BYPASS,
        }
        .assess()
    }

    fn assess(mut self) -> Self {
        let warnings = &mut self.warnings;
        if self.active_utun.is_none() {
            warnings.push("未发现深大校园网 utun".to_string());
        }
        for domain in &self.domains {
            if domain.ipv4.is_empty() {
                warnings.push(format!("{} 没有可用的 IPv4 解析结果", domain.domain));
            }
            for route in &domain.ipv4 {
                if route.fake_ip {
                    warnings.push(format!(
                        "{} 解析到 Fake-IP {}",
                        domain.domain, route.address
                    ));
                }
                if !route.via_active_utun {
                    let interface = route.route_interface.as_deref().unwrap_or("未知");
                    warnings.push(format!(
                        "{} 的 {} 出口 {interface} 未命中校园网 utun",
                        domain.domain, route.address
                    ));
                }
            }
        }
        match self.supplemental_dns {
            Some(true) => {}
            Some(false) => warnings.push("未发现 szu.edu.cn 指向校内 DNS 的补充解析器".to_string()),
            None => warnings.push("无法读取 scutil --dns".to_string()),
        }
        match &self.system_proxy {
            Some(proxy)
                if (proxy.http_enabled
                    || proxy.https_enabled
                    || proxy.socks_enabled
                    || proxy.pac_enabled)
                    && !proxy.campus_excluded =>
            {
                warnings.push("系统代理已开启，排除表缺少 *.szu.edu.cn".to_string());
            }
            Some(_) => {}
            None => warnings.push("无法读取 scutil --proxy".to_string()),
        }
        if !self.env_proxy_variables.is_empty() {
            warnings.push(format!(
                "进程代理变量可能绕过校园网路由（{}）",
                self.env_proxy_variables.join(", ")
            ));
        }
        self.ipv6_bypass_risk = self.public_ipv6_default_route == Some(true)
            && self
                .domains
                .iter()
                .any(|entry| entry.domain == CORE_DOMAINS[0] && !entry.ipv6.is_empty());
        if self.ipv6_bypass_risk {
            warnings.push(
                "存在公网 IPv6 默认路由，且 ehall.szu.edu.cn 有 AAAA 结果，可能绕过校园网 utun"
                    .to_string(),
            );
        } else if self.public_ipv6_default_route.is_none() {
            warnings.push("无法核验公网 IPv6 默认路由".to_string());
        }
        self.network_ok = warnings.is_empty();
        if self.network_ok {
            self.hints.push("AGY 内置浏览器使用独立分区，首次访问 authserver.szu.edu.cn 时若触发 MULTIFACTOR_BROWSER_FINGERPRINT 短信验证，属于一次性设备信任。完成后会在同一分区持久化复用。");
        } else {
            self.hints
                .push("如使用 Surge，将旁路片段中的条目合并到现有配置（... 代表现有条目）。");
        }
        self
    }

    #[must_use]
    pub fn to_json(&self) -> Value {
        json!({
            "active_utun": self.active_utun,
            "domains": self.domains.iter().map(|domain| json!({
                "domain": domain.domain,
                "ipv4": domain.ipv4.iter().map(|route| json!({
                    "address": route.address.to_string(),
                    "fake_ip": route.fake_ip,
                    "route_interface": route.route_interface,
                    "via_active_utun": route.via_active_utun,
                })).collect::<Vec<_>>(),
                "ipv6": domain.ipv6.iter().map(ToString::to_string).collect::<Vec<_>>(),
            })).collect::<Vec<_>>(),
            "supplemental_dns": self.supplemental_dns,
            "system_proxy": self.system_proxy.as_ref().map(|proxy| json!({
                "http_enabled": proxy.http_enabled,
                "https_enabled": proxy.https_enabled,
                "socks_enabled": proxy.socks_enabled,
                "pac_enabled": proxy.pac_enabled,
                "campus_excluded": proxy.campus_excluded,
            })),
            "env_proxy_variables": self.env_proxy_variables,
            "public_ipv6_default_route": self.public_ipv6_default_route,
            "ipv6_bypass_risk": self.ipv6_bypass_risk,
            "network_ok": self.network_ok,
            "warnings": self.warnings,
            "hints": self.hints,
            "proxy_bypass_snippet": self.proxy_bypass_snippet,
        })
    }
}

#[cfg(test)]
#[path = "tests_campus.rs"]
mod tests;

fn output(program: &str, args: &[&str]) -> Option<String> {
    let result = Command::new(program).args(args).output().ok()?;
    result
        .status
        .success()
        .then(|| String::from_utf8_lossy(&result.stdout).into_owned())
}
