#![cfg(windows)]

use std::process::Command;

use concord_tun::{Prefix, TunDevice, TunOptions};

#[tokio::test]
#[ignore = "needs administrator rights and creates a wintun adapter"]
async fn the_compiled_in_wintun_creates_a_device_twice() {
    let options = TunOptions {
        device: Some("concord-wintun-probe".to_owned()),
        inet4_address: Prefix::new([198, 18, 255, 1].into(), 30)
            .into_iter()
            .collect(),
        ..TunOptions::default()
    };
    for _ in 0..2 {
        let device = TunDevice::create(&options).unwrap();
        assert_eq!(device.name(), "concord-wintun-probe");
    }
}

/// The adapter's IPv4 addresses as `address/length`, one per line.
fn ipv4_on(alias: &str) -> String {
    let script = format!(
        "Get-NetIPAddress -InterfaceAlias '{alias}' -AddressFamily IPv4 | \
         ForEach-Object {{ \"$($_.IPAddress)/$($_.PrefixLength)\" }}"
    );
    let shown = Command::new("powershell")
        .args(["-NoProfile", "-Command", &script])
        .output()
        .unwrap();
    String::from_utf8_lossy(&shown.stdout).into_owned()
}

fn has_every_prefix(name: &str, list: &[([u8; 4], u8)]) {
    let options = TunOptions {
        device: Some(name.to_owned()),
        inet4_address: list
            .iter()
            .filter_map(|(addr, len)| Prefix::new((*addr).into(), *len))
            .collect(),
        ..TunOptions::default()
    };
    let device = TunDevice::create(&options).unwrap();
    let shown = ipv4_on(device.name());
    for (addr, len) in list {
        let [a, b, c, d] = addr;
        let expected = format!("{a}.{b}.{c}.{d}/{len}");
        assert!(
            shown.lines().any(|line| line.trim() == expected),
            "{expected} is not on {name}: {shown}"
        );
    }
}

#[tokio::test]
#[ignore = "needs administrator rights and creates a wintun adapter"]
async fn a_single_ipv4_prefix_is_on_the_adapter() {
    has_every_prefix("concord-wintun-one", &[([198, 18, 254, 1], 30)]);
}

#[tokio::test]
#[ignore = "needs administrator rights and creates a wintun adapter"]
async fn every_ipv4_prefix_is_on_the_adapter() {
    has_every_prefix(
        "concord-wintun-two",
        &[([198, 18, 253, 1], 30), ([198, 18, 252, 1], 30)],
    );
}
