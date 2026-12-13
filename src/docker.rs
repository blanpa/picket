//! Docker containers: what they expose and how much power they have.

use crate::util;
use serde::Serialize;

#[derive(Serialize, Clone, Debug, PartialEq)]
pub struct Port {
    pub host_ip: String,
    pub host_port: u16,
    pub container_port: String,
    pub proto: String,
}

impl Port {
    /// Reachable from other machines: bound to every interface, or to the address of a network.
    /// Only a loopback address keeps a port on the laptop.
    pub fn open(&self) -> bool {
        !self.host_ip.parse::<std::net::IpAddr>().map(|ip| ip.is_loopback()).unwrap_or(false)
    }

    /// Bound to every interface, i.e. reachable from every network the laptop is in.
    #[cfg_attr(not(feature = "gui"), allow(dead_code))]
    pub fn everywhere(&self) -> bool {
        matches!(self.host_ip.as_str(), "" | "0.0.0.0" | "::")
    }

    /// The compose line that keeps this port on the laptop.
    pub fn local_binding(&self) -> String {
        let proto = if self.proto == "udp" { "/udp" } else { "" };
        format!("\"127.0.0.1:{}:{}{proto}\"", self.host_port, self.container_port)
    }
}

#[derive(Serialize, Clone, Debug, Default)]
pub struct Container {
    pub name: String,
    pub image: String,
    pub privileged: bool,
    /// Empty or "0"/"root" means the process inside runs as root.
    pub user: String,
    pub host_network: bool,
    /// The Docker control socket is mounted: the container can take over the host.
    pub docker_socket: bool,
    pub added_capabilities: Vec<String>,
    /// Ports that are open right now; empty while the container is stopped.
    pub ports: Vec<Port>,
    /// Ports the container opens whenever it starts.
    pub configured_ports: Vec<Port>,
    /// "running", "restarting", "paused", "exited", "created" …
    pub state: String,
    /// How often Docker has restarted it after it ended by itself.
    pub restarts: u64,
    pub exit_code: i64,
    /// Time of the last start, as Docker writes it.
    pub started: String,
    pub mounts: Vec<Mount>,
    /// docker-compose file that defines the container, if any.
    pub compose_file: String,
    pub compose: Compose,
}

/// A file or folder of the laptop that a container uses.
#[derive(Serialize, Clone, Debug, PartialEq)]
pub struct Mount {
    pub source: String,
    pub writable: bool,
}

/// How `docker compose` started a container, from the labels it puts on it.
#[derive(Serialize, Clone, Debug, Default, PartialEq)]
pub struct Compose {
    pub project: String,
    pub service: String,
    pub dir: String,
    /// Every file the project was started with, in order; later ones extend earlier ones.
    pub files: Vec<String>,
}

impl Container {
    pub fn runs_as_root(&self) -> bool {
        let user = self.user.split(':').next().unwrap_or("");
        user.is_empty() || user == "0" || user == "root"
    }

    pub fn open_ports(&self) -> Vec<&Port> {
        reachable(&self.ports)
    }

    /// The ports that become reachable from the network when the container starts.
    pub fn ports_after_start(&self) -> Vec<&Port> {
        reachable(&self.configured_ports)
    }

    pub fn running(&self) -> bool {
        matches!(self.state.as_str(), "running" | "restarting" | "paused")
    }

    /// Ends again and again right after its start. The counter alone does not say so: it also
    /// holds the crashes of a container that has been running well for weeks.
    pub fn looping(&self) -> bool {
        self.state == "restarting"
            || (self.state == "running"
                && self.restarts >= 3
                && util::parse_time(&self.started).is_some_and(|t| util::now().saturating_sub(t) < LOOP_WINDOW_S))
    }
}

/// Docker waits at most a minute between two restarts, so a looping container started recently.
const LOOP_WINDOW_S: u64 = 600;

/// The ports other machines can reach, once each (Docker lists IPv4 and IPv6 separately).
fn reachable(ports: &[Port]) -> Vec<&Port> {
    let mut seen = std::collections::HashSet::new();
    ports.iter().filter(|p| p.open() && seen.insert((p.host_port, p.proto.as_str()))).collect()
}

/// Port bindings as `docker inspect` writes them: {"80/tcp": [{"HostIp": "", "HostPort": "8080"}]}.
fn parse_ports(bindings: &serde_json::Value) -> Vec<Port> {
    let mut ports = Vec::new();
    for (key, bindings) in bindings.as_object().into_iter().flatten() {
        let (cport, proto) = key.split_once('/').unwrap_or((key.as_str(), "tcp"));
        for b in bindings.as_array().into_iter().flatten() {
            if let Some(hp) = b["HostPort"].as_str().and_then(|p| p.parse().ok()) {
                ports.push(Port {
                    host_ip: b["HostIp"].as_str().unwrap_or("").to_string(),
                    host_port: hp,
                    container_port: cport.to_string(),
                    proto: proto.to_string(),
                });
            }
        }
    }
    ports.sort_by_key(|p| (p.host_port, p.host_ip.clone()));
    ports
}

/// Parse `docker inspect` output (a JSON array of containers).
pub fn parse_inspect(json: &str) -> Vec<Container> {
    let Ok(v) = serde_json::from_str::<serde_json::Value>(json) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for c in v.as_array().into_iter().flatten() {
        let host = &c["HostConfig"];
        let labels = &c["Config"]["Labels"];
        let label = |key: &str| labels[key].as_str().unwrap_or("").to_string();
        let compose = Compose {
            project: label("com.docker.compose.project"),
            service: label("com.docker.compose.service"),
            dir: label("com.docker.compose.project.working_dir"),
            files: label("com.docker.compose.project.config_files").split(',').filter(|f| !f.is_empty()).map(String::from).collect(),
        };
        // Named volumes belong to Docker; only bind mounts point to the user's own files.
        let mounts: Vec<Mount> = c["Mounts"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|m| m["Type"].as_str() == Some("bind"))
            .filter_map(|m| Some(Mount { source: m["Source"].as_str()?.to_string(), writable: m["RW"].as_bool().unwrap_or(true) }))
            .collect();
        out.push(Container {
            name: c["Name"].as_str().unwrap_or("").trim_start_matches('/').to_string(),
            image: c["Config"]["Image"].as_str().unwrap_or("").to_string(),
            privileged: host["Privileged"].as_bool().unwrap_or(false),
            user: c["Config"]["User"].as_str().unwrap_or("").to_string(),
            host_network: host["NetworkMode"].as_str() == Some("host"),
            docker_socket: mounts.iter().any(|m| m.source.ends_with("docker.sock")),
            added_capabilities: host["CapAdd"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|x| x.as_str().map(String::from))
                .collect(),
            ports: parse_ports(&c["NetworkSettings"]["Ports"]),
            configured_ports: parse_ports(&host["PortBindings"]),
            state: c["State"]["Status"].as_str().unwrap_or("").to_string(),
            restarts: c["RestartCount"].as_u64().unwrap_or(0),
            exit_code: c["State"]["ExitCode"].as_i64().unwrap_or(0),
            started: c["State"]["StartedAt"].as_str().unwrap_or("").to_string(),
            mounts,
            compose_file: compose.files.first().unwrap_or(&compose.dir).clone(),
            compose,
        });
    }
    out.sort_by(|a, b| b.open_ports().len().cmp(&a.open_ports().len()).then(a.name.cmp(&b.name)));
    out
}

/// Running containers; None when Docker is not installed or not accessible.
pub fn list() -> Option<Vec<Container>> {
    Some(list_all()?.into_iter().filter(Container::running).collect())
}

/// Running and stopped containers.
pub fn list_all() -> Option<Vec<Container>> {
    if crate::demo::enabled() {
        return Some(crate::demo::containers());
    }
    let ids = util::run("docker", &["ps", "-aq"], 6).filter(|o| o.ok)?;
    let ids: Vec<&str> = ids.stdout.split_whitespace().collect();
    if ids.is_empty() {
        return Some(Vec::new());
    }
    let mut args = vec!["inspect"];
    args.extend(ids);
    let out = util::run("docker", &args, 15).filter(|o| o.ok)?;
    Some(parse_inspect(&out.stdout))
}

#[cfg_attr(not(feature = "gui"), allow(dead_code))]
/// Rewrite the entries under `services: <service>: ports:` that publish `container_port`
/// so that they bind to 127.0.0.1. Returns the new text and the changed lines (before, after);
/// None when nothing needs changing. Works on lines, so comments and layout stay as they are.
pub fn bind_local(compose: &str, service: &str, container_port: &str) -> Option<(String, Vec<(String, String)>)> {
    let mut changes = Vec::new();
    let mut out = String::with_capacity(compose.len() + 32);
    // The keys that enclose the current line, with their indentation.
    let mut keys: Vec<(usize, &str)> = Vec::new();
    for line in compose.split_inclusive('\n') {
        let body = line.trim_end_matches(['\n', '\r']);
        let ending = &line[body.len()..];
        let text = body.trim_start();
        let indent = body.len() - text.len();
        if text.is_empty() || text.starts_with('#') {
            out.push_str(line);
            continue;
        }
        if text == "-" || text.starts_with("- ") {
            // A list item belongs to the key above it, which may sit at the same indentation.
            keys.retain(|(i, _)| *i <= indent);
            let in_ports = matches!(keys.as_slice(), [(_, "services"), (_, s), (_, "ports")] if *s == service);
            if let Some(new) = in_ports.then(|| rewrite_port_line(body, container_port)).flatten() {
                changes.push((text.trim_end().to_string(), new.trim().to_string()));
                out.push_str(&new);
                out.push_str(ending);
                continue;
            }
        } else if let Some(key) = yaml_key(text) {
            keys.retain(|(i, _)| *i < indent);
            keys.push((indent, key));
        }
        out.push_str(line);
    }
    (!changes.is_empty()).then_some((out, changes))
}

/// The key of a YAML mapping line such as `ports:` or `image: nginx`.
fn yaml_key(text: &str) -> Option<&str> {
    let (key, rest) = text.split_once(':')?;
    (rest.is_empty() || rest.starts_with([' ', '\t'])).then(|| key.trim().trim_matches(['"', '\'']))
}

#[cfg_attr(not(feature = "gui"), allow(dead_code))]
fn rewrite_port_line(line: &str, container_port: &str) -> Option<String> {
    let indent_len = line.len() - line.trim_start().len();
    let rest = line.trim_start().strip_prefix("- ")?.trim_start();
    // value, optional trailing comment
    let value = match rest.find(" #") {
        Some(i) => rest[..i].trim_end(),
        None => rest.trim_end(),
    };
    let comment = &rest[value.len()..]; // keeps the spacing in front of the comment
    let quote = value.chars().next().filter(|c| *c == '"' || *c == '\'');
    let inner = match quote {
        Some(q) => value.strip_prefix(q)?.strip_suffix(q)?,
        None => value,
    };
    // [ADDRESS:]HOST:CONTAINER[/proto]; the host part may be a variable such as ${PORT:-8081}.
    let (host, container) = inner.rsplit_once(':')?;
    if container.split('/').next()? != container_port || host.is_empty() || host.contains(' ') {
        return None;
    }
    let host = match bound_address(host) {
        // Already kept on the laptop: leave it alone.
        Some((ip, _)) if ip.is_loopback() => return None,
        // Every interface (0.0.0.0, [::]) or one network (192.168…): replace the address.
        Some((_, port)) => port,
        None if host.starts_with('[') => return None,
        None => host,
    };
    Some(format!("{}- \"127.0.0.1:{host}:{container}\"{comment}", &line[..indent_len]))
}

/// "192.168.1.5:8080" → (192.168.1.5, "8080"), "[::]:8080" → (::, "8080"); None without an address.
fn bound_address(host: &str) -> Option<(std::net::IpAddr, &str)> {
    let (ip, port) = match host.strip_prefix('[') {
        Some(rest) => rest.split_once("]:")?,
        None => host.split_once(':').filter(|(ip, _)| ip.parse::<std::net::Ipv4Addr>().is_ok())?,
    };
    Some((ip.parse().ok()?, port))
}

/// A compose file to change: (path, current text, new text, changed lines).
#[cfg_attr(not(feature = "gui"), allow(dead_code))]
pub type Rewrite = (String, String, String, Vec<(String, String)>);

#[cfg_attr(not(feature = "gui"), allow(dead_code))]
/// How every file of the project would change to keep `container_port` of the service on the laptop.
pub fn plan_restrict(compose: &Compose, container_port: &str) -> Vec<Rewrite> {
    compose
        .files
        .iter()
        .filter_map(|file| {
            let text = std::fs::read_to_string(file).ok()?;
            let (new, changes) = bind_local(&text, &compose.service, container_port)?;
            Some((file.clone(), text, new, changes))
        })
        .collect()
}

#[cfg_attr(not(feature = "gui"), allow(dead_code))]
/// Apply `plan_restrict` (a backup of each changed file is kept next to it) and recreate the project
/// with the same files, name and folder it was started with.
pub fn restrict_port(compose: &Compose, container_port: &str) -> Result<String, String> {
    let plan = plan_restrict(compose, container_port);
    if plan.is_empty() {
        return Err("In der Compose-Datei gibt es keine passende Port-Zeile.".into());
    }
    for (file, text, new, _) in &plan {
        let backup = format!("{file}.picket-sicherung");
        if !std::path::Path::new(&backup).exists() {
            std::fs::write(&backup, text).map_err(|e| format!("{backup}: {e}"))?;
        }
        std::fs::write(file, new).map_err(|e| format!("{file}: {e}"))?;
    }
    let mut args = vec!["compose"];
    if !compose.project.is_empty() {
        args.extend(["--project-name", compose.project.as_str()]);
    }
    if !compose.dir.is_empty() {
        args.extend(["--project-directory", compose.dir.as_str()]);
    }
    for file in &compose.files {
        args.extend(["-f", file.as_str()]);
    }
    args.extend(["up", "-d"]);
    let changed: usize = plan.iter().map(|p| p.3.len()).sum();
    match util::run("docker", &args, 600) {
        Some(o) if o.ok => Ok(format!("{changed} Zeile(n) geändert, Container neu gestartet.")),
        Some(o) => Err(format!("Die Datei ist geändert, aber „docker compose up -d“ meldet: {}", o.stderr.trim().lines().last().unwrap_or(""))),
        None => Err("Die Datei ist geändert, aber „docker compose up -d“ ließ sich nicht starten.".into()),
    }
}

#[derive(Serialize, Clone, Debug, Default, PartialEq)]
pub struct ImageScan {
    pub image: String,
    pub critical: usize,
    pub high: usize,
    /// "CVE-… paket version → fix: titel" for the most severe ones.
    pub examples: Vec<String>,
}

/// Parse `trivy image --format json` output.
pub fn parse_trivy(image: &str, json: &str) -> Option<ImageScan> {
    let v: serde_json::Value = serde_json::from_str(json).ok()?;
    let mut scan = ImageScan { image: image.to_string(), ..Default::default() };
    let mut lines: Vec<(bool, String)> = Vec::new();
    for vuln in v["Results"].as_array().into_iter().flatten().flat_map(|r| r["Vulnerabilities"].as_array().into_iter().flatten()) {
        let critical = match vuln["Severity"].as_str() {
            Some("CRITICAL") => true,
            Some("HIGH") => false,
            _ => continue,
        };
        if critical {
            scan.critical += 1;
        } else {
            scan.high += 1;
        }
        let fixed = vuln["FixedVersion"].as_str().filter(|f| !f.is_empty()).map(|f| format!(" → behoben in {f}")).unwrap_or_default();
        lines.push((
            critical,
            format!(
                "{} · {} {}{fixed} · {}",
                vuln["VulnerabilityID"].as_str().unwrap_or("?"),
                vuln["PkgName"].as_str().unwrap_or("?"),
                vuln["InstalledVersion"].as_str().unwrap_or(""),
                vuln["Title"].as_str().unwrap_or("").chars().take(90).collect::<String>()
            ),
        ));
    }
    lines.sort_by_key(|(critical, _)| !critical);
    scan.examples = lines.into_iter().take(15).map(|(_, l)| l).collect();
    Some(scan)
}

#[cfg_attr(not(feature = "gui"), allow(dead_code))]
/// Trivy in the system directories or, since it is often installed that way, from Homebrew.
/// It runs without privileges, so a copy in a user-managed directory is acceptable here.
fn trivy_path() -> Option<std::path::PathBuf> {
    util::which("trivy").or_else(|| {
        let brew = std::path::PathBuf::from("/home/linuxbrew/.linuxbrew/bin/trivy");
        brew.is_file().then_some(brew)
    })
}

pub fn trivy_available() -> bool {
    trivy_path().is_some()
}

/// Look for known vulnerabilities in a local image (Trivy; the first run downloads its database).
pub fn scan_image(image: &str) -> Result<ImageScan, String> {
    let trivy = trivy_path().ok_or("Trivy ist nicht installiert.")?;
    let out = util::run_at(&trivy, &["image", "--quiet", "--format", "json", "--scanners", "vuln", "--severity", "HIGH,CRITICAL", image], 900)
        .ok_or("Trivy hat nicht rechtzeitig geantwortet.")?;
    if !out.ok {
        return Err(format!("Trivy meldet: {}", out.stderr.trim().lines().last().unwrap_or("unbekannter Fehler")));
    }
    parse_trivy(image, &out.stdout).ok_or_else(|| "Die Ausgabe von Trivy war nicht lesbar.".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn restricts_published_ports_in_compose_files() {
        let file = "services:\n  web:\n    ports:\n      - \"${PORT:-8081}:8080\"\n    restart: unless-stopped\n  api:\n    environment:\n      - REDIS_URL=redis:8080\n    ports:\n    - 9000:9000   # debug\n    - '0.0.0.0:8443:8080/tcp'\n    - \"127.0.0.1:7000:8080\"\n    - 192.168.178.20:8444:8080\n    - \"[::]:8445:8080\"\n    command:\n      - api:8080\n    volumes:\n      - ./data:/data\n";
        let (new, changes) = bind_local(file, "api", "8080").unwrap();
        assert_eq!(changes, [
            ("- '0.0.0.0:8443:8080/tcp'".to_string(), "- \"127.0.0.1:8443:8080/tcp\"".to_string()),
            ("- 192.168.178.20:8444:8080".to_string(), "- \"127.0.0.1:8444:8080\"".to_string()),
            ("- \"[::]:8445:8080\"".to_string(), "- \"127.0.0.1:8445:8080\"".to_string()),
        ]);
        // The other service, the environment, the command, the local binding and the volume stay as they are.
        assert!(new.contains("      - \"${PORT:-8081}:8080\"\n"));
        assert!(new.contains("      - REDIS_URL=redis:8080\n"));
        assert!(new.contains("      - api:8080\n"));
        assert!(new.contains("    - 9000:9000   # debug\n    - \"127.0.0.1:8443:8080/tcp\"\n    - \"127.0.0.1:7000:8080\"\n"));
        assert!(new.contains("      - ./data:/data\n"));
        assert_eq!(new.lines().count(), file.lines().count());
        let (new, changes) = bind_local(file, "web", "8080").unwrap();
        assert_eq!(changes, [("- \"${PORT:-8081}:8080\"".to_string(), "- \"127.0.0.1:${PORT:-8081}:8080\"".to_string())]);
        assert!(new.contains("    - '0.0.0.0:8443:8080/tcp'\n"));
        let (new, changes) = bind_local(file, "api", "9000").unwrap();
        assert_eq!(changes[0].1, "- \"127.0.0.1:9000:9000\"   # debug");
        assert!(new.contains("- \"127.0.0.1:9000:9000\"   # debug\n"));
        assert!(bind_local(file, "api", "1234").is_none());
        assert!(bind_local(file, "db", "8080").is_none());
        assert!(bind_local(&bind_local(file, "api", "8080").unwrap().0, "api", "8080").is_none()); // idempotent
    }

    #[test]
    fn tells_local_ports_from_reachable_ones() {
        let port = |ip: &str| Port { host_ip: ip.into(), host_port: 80, container_port: "80".into(), proto: "tcp".into() };
        for ip in ["", "0.0.0.0", "::"] {
            assert!(port(ip).open() && port(ip).everywhere());
        }
        for ip in ["192.168.178.20", "100.64.1.2", "fd00::1"] {
            assert!(port(ip).open() && !port(ip).everywhere(), "{ip}");
        }
        for ip in ["127.0.0.1", "127.0.0.2", "::1"] {
            assert!(!port(ip).open(), "{ip}");
        }
    }

    #[test]
    fn tells_a_restart_loop_from_old_crashes() {
        let container = |restarts, ago| Container { state: "running".into(), restarts, started: util::format_time(util::now() - ago, "+%FT%T.123456789%:z"), ..Default::default() };
        assert!(container(12, 20).looping());
        assert!(!container(12, 86_400).looping()); // has been running for a day
        assert!(!container(1, 20).looping()); // restarted once
    }

    #[test]
    fn parses_trivy_reports() {
        let json = r#"{"Results":[{"Target":"img (debian 12)","Vulnerabilities":[
            {"VulnerabilityID":"CVE-2024-1","PkgName":"openssl","InstalledVersion":"3.0.1","FixedVersion":"3.0.2","Severity":"HIGH","Title":"buffer overflow"},
            {"VulnerabilityID":"CVE-2024-2","PkgName":"zlib","InstalledVersion":"1.2","Severity":"CRITICAL","Title":"heap corruption"},
            {"VulnerabilityID":"CVE-2024-3","PkgName":"curl","InstalledVersion":"8","Severity":"LOW"}]},
            {"Target":"node","Vulnerabilities":null}]}"#;
        let scan = parse_trivy("img", json).unwrap();
        assert_eq!((scan.critical, scan.high), (1, 1));
        assert_eq!(scan.examples[0], "CVE-2024-2 · zlib 1.2 · heap corruption"); // critical first
        assert_eq!(scan.examples[1], "CVE-2024-1 · openssl 3.0.1 → behoben in 3.0.2 · buffer overflow");
        assert_eq!(parse_trivy("img", r#"{"Results":[]}"#).unwrap().critical, 0);
        assert!(parse_trivy("img", "kaputt").is_none());
    }

    #[test]
    fn parses_inspect_output() {
        let json = r#"[
          {"Name":"/nodered","Config":{"Image":"nodered/node-red","User":"node-red",
             "Labels":{"com.docker.compose.project":"cm","com.docker.compose.service":"nodered","com.docker.compose.project.working_dir":"/home/x/cm","com.docker.compose.project.config_files":"/home/x/cm/docker-compose.yml,/home/x/cm/docker-compose.override.yml"}},
           "HostConfig":{"Privileged":false,"NetworkMode":"cm_default","CapAdd":null},
           "Mounts":[{"Type":"bind","Source":"/home/x/data","RW":true},{"Type":"bind","Source":"/home/x/cfg","RW":false},{"Type":"volume","Source":"/var/lib/docker/volumes/v/_data","RW":true}],
           "State":{"Status":"restarting","ExitCode":1,"StartedAt":"2026-12-12T13:29:30.490881377Z"},"RestartCount":136,
           "NetworkSettings":{"Ports":{"1880/tcp":[{"HostIp":"0.0.0.0","HostPort":"1890"},{"HostIp":"::","HostPort":"1890"}],"9000/tcp":null}}},
          {"Name":"/admin","Config":{"Image":"portainer","User":"","Labels":{}},
           "HostConfig":{"Privileged":true,"NetworkMode":"host","CapAdd":["NET_ADMIN"],
             "PortBindings":{"8000/udp":[{"HostIp":"127.0.0.1","HostPort":"8000"}],"9443/tcp":[{"HostIp":"","HostPort":"9443"}]}},
           "Mounts":[{"Type":"bind","Source":"/var/run/docker.sock","RW":true}],
           "State":{"Status":"exited","ExitCode":0,"StartedAt":"2026-12-12T13:29:30Z"},"RestartCount":0,
           "NetworkSettings":{"Ports":{"8000/udp":[{"HostIp":"127.0.0.1","HostPort":"8000"}]}}}]"#;
        let c = parse_inspect(json);
        assert_eq!(c.len(), 2);
        let node = &c[0]; // sorted: most open ports first
        assert_eq!(node.name, "nodered");
        assert!(!node.runs_as_root() && !node.privileged && !node.docker_socket);
        assert_eq!(node.open_ports().len(), 1); // IPv4 and IPv6 binding of the same port
        assert_eq!(node.open_ports()[0].local_binding(), "\"127.0.0.1:1890:1880\"");
        assert_eq!(node.compose_file, "/home/x/cm/docker-compose.yml");
        assert_eq!(node.compose.project, "cm");
        assert_eq!(node.compose.service, "nodered");
        assert_eq!(node.compose.files, ["/home/x/cm/docker-compose.yml", "/home/x/cm/docker-compose.override.yml"]);
        assert!(node.running() && node.looping());
        assert_eq!((node.restarts, node.exit_code), (136, 1));
        assert_eq!(node.mounts, [Mount { source: "/home/x/data".into(), writable: true }, Mount { source: "/home/x/cfg".into(), writable: false }]);
        let admin = &c[1];
        assert!(!admin.running() && !admin.looping());
        assert_eq!(admin.ports_after_start().iter().map(|p| p.host_port).collect::<Vec<_>>(), [9443]);
        assert!(admin.privileged && admin.host_network && admin.docker_socket && admin.runs_as_root());
        assert!(admin.open_ports().is_empty());
        assert_eq!(admin.ports[0].local_binding(), "\"127.0.0.1:8000:8000/udp\"");
    }
}
