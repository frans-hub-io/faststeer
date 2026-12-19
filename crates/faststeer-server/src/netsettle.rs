//! Waiting for a session pod's network to settle before its browser starts.
//!
//! Chromium watches the addresses and links of its network namespace and treats any change as a
//! network change: connections and DNS lookups in flight then fail with
//! `net::ERR_NETWORK_CHANGED`. In a fresh pod the kernel still runs duplicate address detection
//! on the IPv6 link-local address of the pod's interface for a second or two after the CNI has
//! set it up. When the check ends, the address loses its `tentative` flag, and Chromium sees a
//! changed address. The browser of a CDP session starts with its pod and is handed to the client
//! as soon as it answers, so the client's first navigation could fall into that window.
//!
//! The DevTools forwarder init container of CDP pods (`install-forwarder
//! --wait-network-seconds`) therefore waits, before the browser container starts, until no
//! address of the pod is tentative and the address and link lists have not changed for
//! [`QUIET`]. It gives up after the given number of seconds and lets the browser start anyway.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// How long the addresses and links must stay unchanged.
pub const QUIET: Duration = Duration::from_millis(500);
/// How often they are read.
pub const POLL: Duration = Duration::from_millis(100);

/// `IFA_F_TENTATIVE`: duplicate address detection has not finished.
const IFA_F_TENTATIVE: u32 = 0x40;
/// `IFA_F_DADFAILED`: the check failed; the address stays tentative for good.
const IFA_F_DADFAILED: u32 = 0x08;

/// Where the state of the pod's network namespace is read.
#[derive(Clone, Debug)]
pub struct Sources {
    /// IPv6 addresses with their flags (`/proc/net/if_inet6`).
    pub if_inet6: PathBuf,
    /// Interfaces (`/proc/net/dev`; only the names are used).
    pub dev: PathBuf,
    /// IPv4 routes and local addresses (`/proc/net/fib_trie`).
    pub fib_trie: PathBuf,
    /// Per-interface state (`/sys/class/net`; `operstate` and `flags`).
    pub sys_class_net: PathBuf,
}

impl Default for Sources {
    fn default() -> Self {
        Self {
            if_inet6: "/proc/net/if_inet6".into(),
            dev: "/proc/net/dev".into(),
            fib_trie: "/proc/net/fib_trie".into(),
            sys_class_net: "/sys/class/net".into(),
        }
    }
}

/// The addresses and links at one moment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Snapshot {
    state: String,
    /// IPv6 addresses still under duplicate address detection, as `<address> <interface>`.
    pub tentative: Vec<String>,
}

/// The tentative addresses of `/proc/net/if_inet6`: lines `<address> <index> <prefix> <scope>
/// <flags> <name>` with `IFA_F_TENTATIVE` set and `IFA_F_DADFAILED` clear.
pub fn tentative(if_inet6: &str) -> Vec<String> {
    if_inet6
        .lines()
        .filter_map(|line| {
            let f: Vec<&str> = line.split_whitespace().collect();
            let [addr, _, _, _, flags, name] = f.as_slice() else {
                return None;
            };
            let flags = u32::from_str_radix(flags, 16).ok()?;
            (flags & IFA_F_TENTATIVE != 0 && flags & IFA_F_DADFAILED == 0)
                .then(|| format!("{addr} {name}"))
        })
        .collect()
}

/// The interface names of `/proc/net/dev` (two header lines, then `<name>: <counters>`).
pub fn interfaces(dev: &str) -> Vec<String> {
    let mut v: Vec<String> = dev
        .lines()
        .skip(2)
        .filter_map(|l| l.split_once(':').map(|(n, _)| n.trim().to_string()))
        .filter(|n| !n.is_empty())
        .collect();
    v.sort();
    v
}

fn read(p: &Path) -> String {
    std::fs::read_to_string(p).unwrap_or_default()
}

/// Reads the addresses and links. A file that cannot be read counts as empty (no IPv6, no
/// sysfs).
pub fn snapshot(src: &Sources) -> Snapshot {
    let v6 = read(&src.if_inet6);
    let mut state = String::new();
    for name in interfaces(&read(&src.dev)) {
        let dir = src.sys_class_net.join(&name);
        state.push_str(&format!(
            "{name} {} {}\n",
            read(&dir.join("operstate")).trim(),
            read(&dir.join("flags")).trim()
        ));
    }
    let mut v6_lines: Vec<&str> = v6.lines().collect();
    v6_lines.sort_unstable();
    state.push_str(&v6_lines.join("\n"));
    state.push('\n');
    state.push_str(&read(&src.fib_trie));
    Snapshot {
        tentative: tentative(&v6),
        state,
    }
}

/// How [`wait`] ended.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Settle {
    /// Nothing tentative and nothing changed for the quiet period; the time it took.
    Settled(Duration),
    /// The limit passed first; the addresses still tentative then.
    TimedOut(Vec<String>),
}

/// Waits until no address is tentative and the snapshot has stayed the same for `quiet`, reading
/// every `poll`, for at most `max`.
pub fn wait(src: &Sources, max: Duration, quiet: Duration, poll: Duration) -> Settle {
    let start = Instant::now();
    let mut last = snapshot(src);
    let mut since = start;
    loop {
        if last.tentative.is_empty() && since.elapsed() >= quiet {
            return Settle::Settled(start.elapsed());
        }
        if start.elapsed() >= max {
            return Settle::TimedOut(last.tentative);
        }
        std::thread::sleep(poll);
        let now = snapshot(src);
        if now != last {
            last = now;
            since = Instant::now();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LO: &str = "00000000000000000000000000000001 01 80 10 80       lo";
    const ETH0_TENTATIVE: &str = "fe80000000000000a8c1abfffe012345 02 40 20 40     eth0";
    const ETH0_DONE: &str = "fe80000000000000a8c1abfffe012345 02 40 20 80     eth0";
    const ETH0_FAILED: &str = "fe80000000000000a8c1abfffe012345 02 40 20 48     eth0";
    const DEV: &str = "Inter-|   Receive                            |  Transmit\n face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n    lo:       0       0    0    0    0     0          0         0        0       0    0    0    0     0       0          0\n  eth0:    1234      10    0    0    0     0          0         0      900       8    0    0    0     0       0          0\n";

    #[test]
    fn tentative_addresses_are_found_by_their_flag() {
        assert!(tentative(LO).is_empty());
        assert_eq!(
            tentative(&format!("{LO}\n{ETH0_TENTATIVE}\n")),
            ["fe80000000000000a8c1abfffe012345 eth0"]
        );
        assert!(tentative(ETH0_DONE).is_empty());
        assert!(
            tentative(ETH0_FAILED).is_empty(),
            "a failed check never ends"
        );
        assert!(tentative("garbage\n\n").is_empty());
    }

    #[test]
    fn interface_names_only() {
        assert_eq!(interfaces(DEV), ["eth0", "lo"]);
        assert!(interfaces("").is_empty());
    }

    struct Dir(PathBuf);

    impl Dir {
        fn new(name: &str) -> Self {
            let d = std::env::temp_dir()
                .join(format!("faststeer-netsettle-{name}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&d);
            std::fs::create_dir_all(d.join("sys/eth0")).unwrap();
            std::fs::create_dir_all(d.join("sys/lo")).unwrap();
            std::fs::write(d.join("dev"), DEV).unwrap();
            std::fs::write(d.join("fib_trie"), "Main:\n  +-- 0.0.0.0/0\n").unwrap();
            std::fs::write(d.join("sys/eth0/operstate"), "up\n").unwrap();
            std::fs::write(d.join("sys/lo/operstate"), "unknown\n").unwrap();
            Self(d)
        }

        fn sources(&self) -> Sources {
            Sources {
                if_inet6: self.0.join("if_inet6"),
                dev: self.0.join("dev"),
                fib_trie: self.0.join("fib_trie"),
                sys_class_net: self.0.join("sys"),
            }
        }

        fn v6(&self, lines: &[&str]) {
            std::fs::write(self.0.join("if_inet6"), format!("{}\n", lines.join("\n"))).unwrap();
        }
    }

    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn ms(n: u64) -> Duration {
        Duration::from_millis(n)
    }

    #[test]
    fn a_settled_network_waits_only_for_the_quiet_period() {
        let d = Dir::new("settled");
        d.v6(&[LO, ETH0_DONE]);
        match wait(&d.sources(), ms(5000), ms(200), ms(20)) {
            Settle::Settled(t) => assert!(t >= ms(200) && t < ms(2000), "{t:?}"),
            other => panic!("{other:?}"),
        }
        let missing = Sources {
            if_inet6: d.0.join("none"),
            dev: d.0.join("none"),
            fib_trie: d.0.join("none"),
            sys_class_net: d.0.join("none"),
        };
        assert!(matches!(
            wait(&missing, ms(5000), ms(100), ms(20)),
            Settle::Settled(_)
        ));
    }

    /// The window of `ERR_NETWORK_CHANGED`: the wait lasts until duplicate address detection has
    /// finished and the quiet period has passed after it.
    #[test]
    fn the_wait_ends_after_duplicate_address_detection() {
        let d = Dir::new("dad");
        d.v6(&[LO, ETH0_TENTATIVE]);
        let src = d.sources();
        let flip = std::thread::spawn({
            let d = d.0.clone();
            move || {
                std::thread::sleep(ms(400));
                std::fs::write(d.join("if_inet6"), format!("{LO}\n{ETH0_DONE}\n")).unwrap();
            }
        });
        let t = match wait(&src, ms(5000), ms(200), ms(20)) {
            Settle::Settled(t) => t,
            other => panic!("{other:?}"),
        };
        flip.join().unwrap();
        assert!(
            t >= ms(600),
            "returned {t:?} after start, before the address settled"
        );
    }

    #[test]
    fn a_link_change_restarts_the_quiet_period() {
        let d = Dir::new("link");
        d.v6(&[LO, ETH0_DONE]);
        let src = d.sources();
        let flip = std::thread::spawn({
            let d = d.0.clone();
            move || {
                std::thread::sleep(ms(150));
                std::fs::write(d.join("sys/eth0/operstate"), "lowerlayerdown\n").unwrap();
                std::thread::sleep(ms(150));
                std::fs::write(d.join("sys/eth0/operstate"), "up\n").unwrap();
            }
        });
        let t = match wait(&src, ms(5000), ms(250), ms(20)) {
            Settle::Settled(t) => t,
            other => panic!("{other:?}"),
        };
        flip.join().unwrap();
        assert!(t >= ms(550), "{t:?}");
    }

    #[test]
    fn a_check_that_never_ends_times_out_naming_the_address() {
        let d = Dir::new("timeout");
        d.v6(&[LO, ETH0_TENTATIVE]);
        assert_eq!(
            wait(&d.sources(), ms(300), ms(50), ms(20)),
            Settle::TimedOut(vec!["fe80000000000000a8c1abfffe012345 eth0".into()])
        );
    }
}
