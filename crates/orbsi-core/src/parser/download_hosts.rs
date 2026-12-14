//! Runtime-only destination addresses for download edges that can close before
//! ServerHello when the upstream proxy receives a hostname. Mihomo matches the
//! original domain against the user's rules, then sends the selected node an IP.
//! The browser still supplies the original TLS SNI, certificate name and HTTP Host.
use serde_yaml_ng::{Mapping, Value};

// Both names share this CDN pool. Keep the list exact: even sibling names can
// point to a different origin. Recheck DNS and TLS with verify_download_edges
// when updating the bundled rules. Remove entries once domain dials work again.
const EDGES: [&str; 2] = [
    "objects.githubusercontent.com",
    "media.githubusercontent.com",
];
const ADDRESSES: [&str; 4] = [
    "185.199.108.133",
    "185.199.109.133",
    "185.199.110.133",
    "185.199.111.133",
];

pub(super) fn apply(map: &mut Mapping) {
    let Some(hosts) = map
        .entry(Value::String("hosts".into()))
        .or_insert_with(|| Value::Mapping(Mapping::new()))
        .as_mapping_mut()
    else {
        return;
    };
    for host in EDGES {
        if !hosts
            .keys()
            .filter_map(Value::as_str)
            .any(|key| covers(key, host))
        {
            hosts.insert(
                host.into(),
                Value::Sequence(ADDRESSES.into_iter().map(Value::from).collect()),
            );
        }
    }
}

// An exact entry would shadow a subscription's wildcard, including a block
// or a private mirror. Respect Mihomo's case-insensitive, label-wise matching.
fn covers(pattern: &str, host: &str) -> bool {
    let mut labels = host.rsplit('.');
    for part in pattern.rsplit('.') {
        if part == "+" {
            return true;
        }
        let Some(label) = labels.next() else {
            return false;
        };
        if part.is_empty() {
            return true;
        }
        if part != "*" && !label.eq_ignore_ascii_case(part) {
            return false;
        }
    }
    labels.next().is_none()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn respects_existing_hosts_and_does_not_pin_siblings() {
        for key in [
            "OBJECTS.githubusercontent.com",
            "*.githubusercontent.com",
            "+.githubusercontent.com",
            ".githubusercontent.com",
            "objects.*.com",
            "+.*",
        ] {
            let mut map: Mapping = serde_yaml_ng::from_str(&format!(
                "hosts:\n  '{key}': 0.0.0.0\n  other.example: mirror.example\n"
            ))
            .unwrap();
            apply(&mut map);
            let hosts = map["hosts"].as_mapping().unwrap();
            assert_eq!(hosts[key], "0.0.0.0");
            assert_eq!(hosts["other.example"], "mirror.example");
            assert!(!hosts.contains_key(EDGES[0]));
            assert!(!hosts.contains_key("raw.githubusercontent.com"));
            let mut repeated = map.clone();
            apply(&mut repeated);
            assert_eq!(repeated, map);
        }
    }

    #[tokio::test]
    #[ignore = "Maintainer check against live DNS and HTTPS on every configured edge"]
    async fn verify_download_edges() {
        use std::time::Duration;
        for host in EDGES {
            // A local TUN or hosts file may return synthetic or pinned addresses.
            let dns: serde_json::Value = reqwest::Client::new()
                .get("https://dns.google/resolve")
                .query(&[("name", host), ("type", "A")])
                .timeout(Duration::from_secs(10))
                .send()
                .await
                .unwrap()
                .error_for_status()
                .unwrap()
                .json()
                .await
                .unwrap();
            let answers = dns["Answer"].as_array().expect("DNS answers");
            for addr in ADDRESSES {
                let target = (addr.parse::<std::net::IpAddr>().unwrap(), 443).into();
                assert!(
                    answers
                        .iter()
                        .any(|rr| rr["type"] == 1 && rr["data"] == addr),
                    "Review {host} address {addr}"
                );
                let response = reqwest::Client::builder()
                    .no_proxy()
                    .resolve(host, target)
                    .timeout(Duration::from_secs(10))
                    .redirect(reqwest::redirect::Policy::none())
                    .build()
                    .unwrap()
                    .head(format!("https://{host}/"))
                    .send()
                    .await
                    .unwrap();
                assert!(!response.status().is_server_error(), "{host} via {addr}");
            }
        }
    }
}
