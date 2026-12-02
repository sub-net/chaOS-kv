//! Zero-dependency `no_std` IPv6 CIDR + PVH `-append` cmdline parser.
//!
//! Example cmdline:
//! `ip=2001:db8:100::20/64 port=6379 gw=2001:db8:100::1 role=primary cluster=1`

/// Replication role on the raw Layer-2 Ethernet fabric (`0x88B5`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Primary,
    Replica,
}

impl Role {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Primary => "primary",
            Self::Replica => "replica",
        }
    }
}

/// Parsed runtime network and replication configuration for `chaOS-kv`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NetConfig {
    pub ipv6: [u16; 8],
    pub prefix_len: u8,
    pub gateway: Option<[u16; 8]>,
    pub port: u16,
    pub role: Role,
    pub cluster_id: u16,
}

impl Default for NetConfig {
    fn default() -> Self {
        Self {
            // RFC 3849 / ULA local test default (`fd00:dead:beef::20/64`)
            ipv6: [0xfd00, 0xdead, 0xbeef, 0, 0, 0, 0, 0x0020],
            prefix_len: 64,
            gateway: None,
            port: 6379,
            role: Role::Primary,
            cluster_id: 1,
        }
    }
}

/// Parse space-separated `key=value` pairs from PVH `-append` (or compile-time defaults).
pub fn parse_cmdline(cmdline: &str) -> NetConfig {
    let mut cfg = NetConfig::default();
    for token in cmdline.split_whitespace() {
        if let Some(val) = token.strip_prefix("ip=") {
            if let Some((addr, pfx)) = parse_ipv6_cidr(val) {
                cfg.ipv6 = addr;
                cfg.prefix_len = pfx;
            }
        } else if let Some(val) = token.strip_prefix("gw=") {
            if let Some(addr) = parse_ipv6(val) {
                cfg.gateway = Some(addr);
            }
        } else if let Some(val) = token.strip_prefix("port=") {
            if let Ok(p) = val.parse::<u16>()
                && p > 0
            {
                cfg.port = p;
            }
        } else if let Some(val) = token.strip_prefix("role=") {
            if val.eq_ignore_ascii_case("replica") || val.eq_ignore_ascii_case("standby") {
                cfg.role = Role::Replica;
            } else if val.eq_ignore_ascii_case("primary") || val.eq_ignore_ascii_case("master") {
                cfg.role = Role::Primary;
            }
        } else if let Some(val) = token.strip_prefix("cluster=") {
            if let Ok(cid) = val.parse::<u16>() {
                cfg.cluster_id = cid;
            }
        }
    }
    cfg
}

/// Parse an IPv6 address with optional `/prefix` (defaults to `/64`).
pub fn parse_ipv6_cidr(s: &str) -> Option<([u16; 8], u8)> {
    if let Some((addr_part, pfx_part)) = s.split_once('/') {
        let addr = parse_ipv6(addr_part)?;
        let pfx = pfx_part.parse::<u8>().ok()?;
        if pfx > 128 {
            return None;
        }
        Some((addr, pfx))
    } else {
        Some((parse_ipv6(s)?, 64))
    }
}

/// Parse a canonical or compressed (`::`) IPv6 address into 8 big-endian `u16` segments.
pub fn parse_ipv6(s: &str) -> Option<[u16; 8]> {
    let s = s.trim().trim_start_matches('[').trim_end_matches(']');
    if s.is_empty() {
        return None;
    }

    let mut out = [0u16; 8];
    if let Some((left, right)) = s.split_once("::") {
        if right.contains("::") {
            return None;
        }
        let mut l_cnt = 0usize;
        if !left.is_empty() {
            for part in left.split(':') {
                if l_cnt >= 8 || part.is_empty() || part.len() > 4 {
                    return None;
                }
                out[l_cnt] = u16::from_str_radix(part, 16).ok()?;
                l_cnt += 1;
            }
        }
        let mut r_vals = [0u16; 8];
        let mut r_cnt = 0usize;
        if !right.is_empty() {
            for part in right.split(':') {
                if r_cnt >= 8 || part.is_empty() || part.len() > 4 {
                    return None;
                }
                r_vals[r_cnt] = u16::from_str_radix(part, 16).ok()?;
                r_cnt += 1;
            }
        }
        if l_cnt + r_cnt > 7 {
            return None;
        }
        let start = 8 - r_cnt;
        out[start..8].copy_from_slice(&r_vals[..r_cnt]);
        Some(out)
    } else {
        let mut idx = 0usize;
        for part in s.split(':') {
            if idx >= 8 || part.is_empty() || part.len() > 4 {
                return None;
            }
            out[idx] = u16::from_str_radix(part, 16).ok()?;
            idx += 1;
        }
        if idx != 8 {
            return None;
        }
        Some(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_compressed_ipv6_cidr_gw_and_port() {
        let cfg = parse_cmdline("ip=2001:db8:100::20/64 gw=fe80::1 port=6380");
        assert_eq!(cfg.ipv6, [0x2001, 0x0db8, 0x0100, 0, 0, 0, 0, 0x0020]);
        assert_eq!(cfg.prefix_len, 64);
        assert_eq!(cfg.gateway, Some([0xfe80, 0, 0, 0, 0, 0, 0, 1]));
        assert_eq!(cfg.port, 6380);
        assert_eq!(parse_ipv6("::1"), Some([0, 0, 0, 0, 0, 0, 0, 1]));
        assert_eq!(parse_ipv6("2001:db8::1::2"), None);
    }
}
