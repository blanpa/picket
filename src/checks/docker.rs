use super::Ctx;
use crate::docker::{self, Container};
use crate::model::{Category, Finding, Status};
use crate::util;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

const CAT: Category = Category::Docker;

/// A file or folder of the laptop that a container uses.
#[derive(Clone, Copy, PartialEq)]
enum Found {
    Yes,
    No,
    /// An empty folder that belongs to root: what Docker creates when the original is gone.
    Hollow,
}

fn look(path: &str) -> Found {
    let path = Path::new(path);
    // "Permission denied" does not mean that nothing is there.
    if matches!(path.try_exists(), Ok(false)) {
        return Found::No;
    }
    let of_root = std::fs::metadata(path).is_ok_and(|m| m.is_dir() && m.uid() == 0);
    if of_root && std::fs::read_dir(path).is_ok_and(|mut rd| rd.next().is_none()) {
        return Found::Hollow;
    }
    Found::Yes
}

fn restarts(containers: &[Container]) -> Finding {
    let looping: Vec<&Container> = containers.iter().filter(|c| c.looping()).collect();
    let f = Finding::new("docker.restarts", CAT, "Container, die ständig neu starten").why(
        "Der Dienst kommt nicht hoch, und Docker versucht es endlos weiter. Das kostet dauernd Rechenzeit, und der Dienst ist trotzdem nicht da. \
         Oft fehlt eine Datei, oder der Container darf in einen Ordner nicht schreiben.",
    );
    if looping.is_empty() {
        return f.set(Status::Ok, "Kein Container startet ständig neu.");
    }
    f.set(Status::Warn, format!("{} ständig neu.", util::plural(looping.len(), "Container startet", "Container starten")))
        .details(looping.iter().map(|c| match c.exit_code {
            // Docker also reports 0 while the container is up between two crashes.
            0 => format!("{} – {} Neustarts", c.name, c.restarts),
            code => format!("{} – {} Neustarts, zuletzt beendet mit Code {code}", c.name, c.restarts),
        }))
        .fix_cmds(
            "Der Grund steht meist in den letzten Zeilen des Protokolls. Wird der Container nicht gebraucht, ihn stoppen.",
            looping.iter().flat_map(|c| [format!("docker logs --tail 30 {}", c.name), format!("docker stop {}", c.name)]).collect(),
        )
}

/// Containers whose folders, files or compose file are gone, usually because the project was moved.
fn missing_files(containers: &[Container], look: &dyn Fn(&str) -> Found) -> Finding {
    let f = Finding::new("docker.files", CAT, "Container, deren Dateien fehlen").why(
        "Wurde ein Projektordner verschoben oder gelöscht, legt Docker die fehlenden Pfade beim nächsten Start leer und mit root als Besitzer an. \
         Der Dienst läuft dann ohne seine Daten und Einstellungen, auch ohne die, die ihn absichern. \
         Ohne die Compose-Datei lässt sich der Container nicht mehr ändern oder aktualisieren.",
    );
    let mut details = Vec::new();
    let (mut broken, mut orphaned, mut stopped) = (0, 0, Vec::new());
    for c in containers {
        let compose: Vec<&String> = c.compose.files.iter().filter(|p| look(p) == Found::No).collect();
        let mounts: Vec<String> = c
            .mounts
            .iter()
            .filter_map(|m| match look(&m.source) {
                Found::No => Some(format!("{} – fehlt: {}", c.name, m.source)),
                // An empty folder is normal before a service has written to it. It is not when
                // the service cannot write there, or when the rest of the project is gone too.
                Found::Hollow if !m.writable || !compose.is_empty() => Some(format!("{} – leerer Ordner von root: {}", c.name, m.source)),
                _ => None,
            })
            .collect();
        if mounts.is_empty() && compose.is_empty() {
            continue;
        }
        if !c.running() {
            stopped.push(c.name.as_str());
            continue;
        }
        if mounts.is_empty() {
            orphaned += 1;
        } else {
            broken += 1;
        }
        details.extend(mounts);
        details.extend(compose.iter().map(|p| format!("{} – Compose-Datei fehlt: {p}", c.name)));
    }
    if !stopped.is_empty() {
        details.push(format!("Gestoppt: {}", stopped.join(", ")));
    }
    let f = if broken > 0 {
        f.set(Status::Warn, format!("{} ohne alle eingebundenen Dateien.", util::plural(broken, "Container läuft", "Container laufen")))
    } else if orphaned > 0 {
        f.set(Status::Info, format!("Bei {} fehlt die Compose-Datei.", util::plural(orphaned, "laufenden Container", "laufenden Containern")))
    } else if !stopped.is_empty() {
        f.set(Status::Info, format!("Bei {} fehlen Dateien des Projekts.", util::plural(stopped.len(), "gestoppten Container", "gestoppten Containern")))
    } else {
        return f.set(Status::Ok, "Alle eingebundenen Ordner und Compose-Dateien sind vorhanden.");
    };
    f.details(details).fix(
        "Ist das Projekt umgezogen, den Container im neuen Ordner neu erstellen. Container, die du nicht mehr brauchst, löschen.",
        &["docker compose up -d", "docker rm <container>"],
    )
}

/// Stopped containers open their ports again as soon as somebody starts them.
fn dormant(containers: &[Container]) -> Option<Finding> {
    let lines: Vec<String> = containers
        .iter()
        .filter(|c| !c.running())
        .filter_map(|c| {
            let ports: Vec<String> = c.ports_after_start().iter().map(|p| format!("{}/{}", p.proto, p.host_port)).collect();
            (!ports.is_empty()).then(|| format!("{}: {}", c.name, ports.join(", ")))
        })
        .collect();
    (!lines.is_empty()).then(|| {
        Finding::new("docker.stopped", CAT, "Gestoppte Container mit offenen Ports")
            .set(Status::Info, format!("{} beim Start Ports für das ganze Netz.", util::plural(lines.len(), "gestoppter Container öffnet", "gestoppte Container öffnen")))
            .details(lines)
            .why("Docker umgeht die Firewall: Sobald so ein Container wieder startet, ist er aus dem Netz erreichbar. Bei alten Testcontainern vergisst man das leicht.")
            .fix("Container, die du nicht mehr brauchst, löschen. Bei den anderen 127.0.0.1 vor den Port setzen.", &["docker rm <container>"])
    })
}

pub fn check(_ctx: &Ctx) -> Vec<Finding> {
    let Some(all) = docker::list_all() else {
        return Vec::new(); // no Docker, or no access to it
    };
    let mut out = vec![restarts(&all), missing_files(&all, &look)];
    out.extend(dormant(&all));
    let containers: Vec<Container> = all.into_iter().filter(Container::running).collect();
    if containers.is_empty() {
        out.push(Finding::new("docker.none", CAT, "Container").set(Status::Ok, "Es läuft kein Container."));
        return out;
    }

    // Ports open to the network
    let open: Vec<(String, String, String)> = containers
        .iter()
        .flat_map(|c| {
            c.open_ports().into_iter().map(move |p| {
                (
                    format!("{}/{} – Container „{}“", p.proto, p.host_port, c.name),
                    p.local_binding(),
                    c.compose_file.clone(),
                )
            })
        })
        .collect();
    let f = Finding::new("docker.ports", CAT, "Aus dem Netz erreichbare Container-Ports").why(
        "Docker schreibt eigene Firewall-Regeln. Ein mit „8080:80“ veröffentlichter Port ist aus dem ganzen Netz erreichbar – auch bei eingeschalteter ufw.",
    );
    out.push(if open.is_empty() {
        f.set(Status::Ok, "Kein Container-Port ist an alle Netze gebunden.")
    } else {
        let mut f = f.set(
            Status::Warn,
            format!("{} aus dem Netz erreichbar.", util::plural(open.len(), "Container-Port ist", "Container-Ports sind")),
        );
        for (what, binding, file) in &open {
            f = f.detail(what.clone());
            f = f.detail(format!("   ersetzen durch: {binding}{}", if file.is_empty() { String::new() } else { format!("   (in {file})") }));
        }
        f.fix(
            "In der Compose-Datei (bzw. bei „docker run -p“) 127.0.0.1 voranstellen, wenn der Dienst nur auf diesem Laptop gebraucht wird, und den Container neu erstellen.",
            &["docker compose up -d"],
        )
    });

    // Containers that can take over the host
    let powerful: Vec<String> = containers
        .iter()
        .filter(|c| c.privileged || c.docker_socket)
        .map(|c| {
            let mut why = Vec::new();
            if c.privileged {
                why.push("privilegiert");
            }
            if c.docker_socket {
                why.push("Zugriff auf docker.sock");
            }
            format!("{} – {}", c.name, why.join(", "))
        })
        .collect();
    let f = Finding::new("docker.power", CAT, "Container mit Zugriff auf das Wirtssystem").why(
        "Ein privilegierter Container oder einer mit eingehängtem docker.sock kann den ganzen Laptop übernehmen. Wird so ein Dienst gehackt, hilft die Container-Grenze nicht.",
    );
    out.push(if powerful.is_empty() {
        f.set(Status::Ok, "Kein Container ist privilegiert oder hat Zugriff auf den Docker-Socket.")
    } else {
        f.set(Status::Warn, format!("{} das Wirtssystem übernehmen.", util::plural(powerful.len(), "Container kann", "Container können")))
            .details(powerful)
            .fix("Nur einsetzen, wenn es wirklich nötig ist (z. B. Verwaltungswerkzeuge), und solche Container nie aus dem Netz erreichbar machen.", &[])
    });

    // Host network, added capabilities, root
    let host_net: Vec<String> = containers.iter().filter(|c| c.host_network).map(|c| c.name.clone()).collect();
    if !host_net.is_empty() {
        out.push(
            Finding::new("docker.hostnet", CAT, "Container im Netz des Laptops")
                .set(Status::Info, format!("{} das Netzwerk des Laptops direkt (network_mode: host).", util::plural(host_net.len(), "Container nutzt", "Container nutzen")))
                .details(host_net)
                .why("Solche Container öffnen ihre Ports direkt auf dem Laptop; die Portliste oben zeigt sie nicht als Docker-Freigabe."),
        );
    }
    let root: Vec<String> = containers.iter().filter(|c| c.runs_as_root()).map(|c| c.name.clone()).collect();
    let f = Finding::new("docker.root", CAT, "Container, die als root laufen")
        .why("Läuft der Dienst im Container als root, hat ein Angreifer nach einem Ausbruch aus dem Container sofort Root-Rechte auf dem Laptop.");
    out.push(if root.is_empty() {
        f.set(Status::Ok, format!("Alle {} Container laufen mit einem eingeschränkten Benutzer.", containers.len()))
    } else {
        f.set(Status::Info, format!("{} von {} Containern laufen als root.", root.len(), containers.len()))
            .details(root)
            .fix("Wo das Image es unterstützt, in der Compose-Datei einen Benutzer setzen.", &["user: \"1000:1000\""])
    });
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::docker::{Compose, Mount, Port};

    fn container(name: &str, state: &str, mounts: &[(&str, bool)], compose: &str) -> Container {
        Container {
            name: name.into(),
            state: state.into(),
            mounts: mounts.iter().map(|(source, writable)| Mount { source: source.to_string(), writable: *writable }).collect(),
            compose: Compose { files: vec![compose.into()], ..Default::default() },
            ..Default::default()
        }
    }

    /// Paths say what is there: /gone…, /hollow…, anything else exists.
    fn pretend(path: &str) -> Found {
        match path {
            p if p.starts_with("/gone") => Found::No,
            p if p.starts_with("/hollow") => Found::Hollow,
            _ => Found::Yes,
        }
    }

    #[test]
    fn finds_containers_without_their_files() {
        let check = |c: &[Container]| {
            let f = missing_files(c, &pretend);
            (f.status, f.summary, f.details)
        };
        // A folder nobody has written to yet is fine as long as the project is there.
        let fine = container("fine", "running", &[("/data", true), ("/hollow/logs", true)], "/p/compose.yml");
        assert_eq!(check(std::slice::from_ref(&fine)).0, Status::Ok);
        // A file that became an empty folder, read-only for the container.
        let config = container("config", "running", &[("/hollow/config.yml", false)], "/p/compose.yml");
        // The project was moved, Docker created the folder anew.
        let moved = container("moved", "restarting", &[("/hollow/data", true)], "/gone/compose.yml");
        let old = container("old", "exited", &[("/gone/data", true)], "/gone/compose.yml");
        let (status, summary, details) = check(&[fine.clone(), config, moved, old.clone()]);
        assert_eq!((status, summary.as_str()), (Status::Warn, "2 Container laufen ohne alle eingebundenen Dateien."));
        assert_eq!(
            details,
            [
                "config – leerer Ordner von root: /hollow/config.yml",
                "moved – leerer Ordner von root: /hollow/data",
                "moved – Compose-Datei fehlt: /gone/compose.yml",
                "Gestoppt: old"
            ]
        );
        // Nothing that runs is affected: a note, not a warning.
        let (status, summary, _) = check(&[fine, old.clone()]);
        assert_eq!((status, summary.as_str()), (Status::Info, "Bei 1 gestoppten Container fehlen Dateien des Projekts."));
        let orphan = container("orphan", "running", &[], "/gone/compose.yml");
        let (status, summary, _) = check(&[orphan, old]);
        assert_eq!((status, summary.as_str()), (Status::Info, "Bei 1 laufenden Container fehlt die Compose-Datei."));
    }

    #[test]
    fn recognises_missing_paths() {
        let dir = std::env::temp_dir().join(format!("picket-test-look-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (there, gone) = (dir.display().to_string(), dir.join("x").display().to_string());
        assert!(look(&there) == Found::Yes || util::uid() == 0); // empty, but not root's
        assert!(look(&gone) == Found::No);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn lists_only_stopped_containers_that_open_up() {
        let port = |ip: &str, host_port| Port { host_ip: ip.into(), host_port, container_port: "80".into(), proto: "tcp".into() };
        let with = |name: &str, state: &str, ports: Vec<Port>| Container { configured_ports: ports, ..container(name, state, &[], "/p/compose.yml") };
        let f = dormant(&[
            with("web", "exited", vec![port("", 8081), port("", 8082)]),
            with("local", "exited", vec![port("127.0.0.1", 5432)]),
            with("live", "running", vec![port("", 80)]),
        ])
        .unwrap();
        assert_eq!(f.details, ["web: tcp/8081, tcp/8082"]);
        assert!(dormant(&[with("local", "exited", vec![port("127.0.0.1", 5432)])]).is_none());
    }
}
