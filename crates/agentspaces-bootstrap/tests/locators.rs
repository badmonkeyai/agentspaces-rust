// Copyright 2026 Bad Monkey, Inc.
// Author: Al Baker
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     https://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//! The locators against Java's behavior (Java `LocatorsTest`): URL guards, redirects, signatures and pins, group selection, the document file,
//! TXT, SRV ordering, DNS-SD, Kubernetes names, the domain finder, and assembly.

use std::sync::Arc;
use std::time::Duration;

use agentspaces::bootstrap::{BeaconLocator, BeaconRequest, BootstrapSettings, K8sSettings};
use agentspaces::wire::beacon::{self, Group};
use agentspaces::wire::identity::Identity;
use agentspaces_bootstrap::{
    DnsSdLocator, DocumentLocator, DomainFinder, InMemoryResolver, K8sLocator, SrvLocator,
    TxtLocator, UrlLocator, UrlOptions, assemble,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

const ID: &str = "z3Lmhu2YGB3TMwV4qC3jzLvDZXdC7VEsSLRzE265QejnH";

fn signed(issuer: &Identity, groups: Vec<Group>) -> Vec<u8> {
    beacon::to_json(&beacon::sign_document(issuer, "2026-11-26T00:00:00Z", 120, groups).unwrap())
}

fn research() -> Group {
    Group::new("research")
        .with_id(&format!("aspace://{ID}"))
        .with_seed("tls", "b.example:7500")
        .with_seed("tcp", "a.example:7500")
}

/// Serves a few routes, as many times as asked; `Host`-relative redirects and a large body.
async fn serve(document: Vec<u8>) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                return;
            };
            let document = document.clone();
            tokio::spawn(async move {
                let mut buffer = vec![0u8; 4096];
                let n = socket.read(&mut buffer).await.unwrap_or(0);
                let request = String::from_utf8_lossy(&buffer[..n]);
                let path = request.split_whitespace().nth(1).unwrap_or("/").to_owned();
                let (status, location, body): (&str, Option<String>, Vec<u8>) = match path.as_str()
                {
                    "/.well-known/agentspaces/beacon.json" => ("200 OK", None, document),
                    "/hop" => (
                        "302 Found",
                        Some("/.well-known/agentspaces/beacon.json".into()),
                        Vec::new(),
                    ),
                    "/hop3" => ("302 Found", Some("/hop2".into()), Vec::new()),
                    "/hop2" => ("302 Found", Some("/hop".into()), Vec::new()),
                    "/away" => (
                        "302 Found",
                        Some("http://elsewhere.invalid/x".into()),
                        Vec::new(),
                    ),
                    "/big" => ("200 OK", None, vec![b' '; 70 * 1024]),
                    _ => ("404 Not Found", None, Vec::new()),
                };
                let mut head = format!(
                    "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n",
                    body.len()
                );
                if let Some(location) = location {
                    head.push_str(&format!("Location: {location}\r\n"));
                }
                head.push_str("\r\n");
                let _ = socket.write_all(head.as_bytes()).await;
                let _ = socket.write_all(&body).await;
            });
        }
    });
    base
}

fn local() -> UrlOptions {
    UrlOptions {
        allow_plain: true,
        allow_private: true,
        ..UrlOptions::default()
    }
}

fn by_name() -> BeaconRequest {
    BeaconRequest::new("research", None, "tls")
}

#[tokio::test]
async fn a_signed_document_gives_its_group_seeds_founding_and_parameters() {
    let issuer = Identity::generate().unwrap();
    let base = serve(signed(
        &issuer,
        vec![research().with_parameter("region", "east").unwrap()],
    ))
    .await;
    let locator = UrlLocator::new(
        vec![format!("{base}/.well-known/agentspaces/beacon.json")],
        local(),
    )
    .unwrap();

    let hint = locator.locate(&by_name()).await.unwrap();
    assert_eq!(
        hint.endpoints.iter().map(|e| e.key()).collect::<Vec<_>>(),
        ["tls://b.example:7500", "tcp://a.example:7500"]
    );
    assert_eq!(hint.group_id.as_deref(), Some(ID));
    assert_eq!(hint.parameters["beacon"], issuer.peer_id());
    assert_eq!(hint.parameters["region"], "east");
    assert_eq!(hint.ttl, Duration::from_secs(120));
    assert!(
        hint.evidence.contains("(research, 2 seeds)"),
        "{}",
        hint.evidence
    );

    let by_id = BeaconRequest::new("whatever", Some(format!("aspace://{ID}")), "tls");
    assert_eq!(
        locator.locate(&by_id).await.unwrap().endpoints.len(),
        2,
        "an id request matches by id alone"
    );
    let missing = locator
        .locate(&BeaconRequest::new("other", None, "tls"))
        .await
        .unwrap();
    assert!(
        missing.is_empty() && missing.evidence.ends_with("no group other"),
        "{}",
        missing.evidence
    );
}

#[tokio::test]
async fn the_url_guards_refuse_plain_private_unsigned_unpinned_far_redirects_and_big_bodies() {
    let issuer = Identity::generate().unwrap();
    let base = serve(signed(&issuer, vec![research()])).await;
    let url = format!("{base}/.well-known/agentspaces/beacon.json");
    let error = |options: UrlOptions, url: String| async move {
        UrlLocator::new(vec![url], options)
            .unwrap()
            .locate(&by_name())
            .await
            .unwrap_err()
            .0
    };
    assert!(
        error(UrlOptions::default(), url.clone())
            .await
            .contains("url-allow-plain")
    );
    assert!(
        error(
            UrlOptions {
                allow_plain: true,
                ..UrlOptions::default()
            },
            url.clone()
        )
        .await
        .contains("private")
    );
    assert!(
        error(
            UrlOptions {
                pin: Some("zSomeoneElse".into()),
                ..local()
            },
            url.clone()
        )
        .await
        .contains("zSomeoneElse")
    );
    assert!(
        error(local(), format!("{base}/away"))
            .await
            .contains("another host")
    );
    assert!(
        error(local(), format!("{base}/big"))
            .await
            .contains("over 65536 bytes")
    );
    assert!(
        error(local(), format!("{base}/hop3"))
            .await
            .contains("two redirects")
    );
    assert_eq!(
        UrlLocator::new(vec![format!("{base}/hop")], local())
            .unwrap()
            .locate(&by_name())
            .await
            .unwrap()
            .endpoints
            .len(),
        2
    );

    let unsigned = beacon::to_json(&beacon::BeaconDocument {
        v: 1,
        issuer: None,
        issuer_key: None,
        issued: None,
        ttl: 60,
        groups: vec![research()],
        signature: None,
    });
    let plain = serve(unsigned).await + "/.well-known/agentspaces/beacon.json";
    assert!(error(local(), plain.clone()).await.contains("not signed"));
    let allowed = UrlLocator::new(
        vec![plain],
        UrlOptions {
            allow_unsigned: true,
            ..local()
        },
    )
    .unwrap();
    assert_eq!(allowed.locate(&by_name()).await.unwrap().endpoints.len(), 2);
}

#[tokio::test]
async fn a_document_file_is_read_at_every_locate() {
    let dir = std::env::temp_dir().join(format!("aspace-doc-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("beacon.json");
    let locator = DocumentLocator::new(&path, false, None);
    assert!(!locator.can_locate());
    assert!(locator.locate(&by_name()).await.unwrap().is_empty());
    std::fs::write(
        &path,
        signed(&Identity::generate().unwrap(), vec![research()]),
    )
    .unwrap();
    assert!(locator.can_locate());
    assert_eq!(locator.locate(&by_name()).await.unwrap().endpoints.len(), 2);
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn srv_records_sort_by_priority_and_drop_a_dot_target() {
    let resolver = Arc::new(
        InMemoryResolver::new()
            .with_srv("_aspace._tcp.seeds.example", 20, 0, 7502, "c.example.")
            .with_srv("_aspace._tcp.seeds.example", 10, 0, 7500, "a.example.")
            .with_srv("_aspace._tcp.seeds.example", 10, 0, 7501, "b.example.")
            .with_srv("_aspace._tcp.seeds.example", 30, 0, 0, "."),
    );
    let hint = SrvLocator::new(resolver, "_aspace._tcp.seeds.example", None)
        .locate(&by_name())
        .await
        .unwrap();
    assert_eq!(
        hint.endpoints.iter().map(|e| e.key()).collect::<Vec<_>>(),
        [
            "tls://a.example:7500",
            "tls://b.example:7501",
            "tls://c.example:7502"
        ]
    );
    assert_eq!(hint.group_id, None, "SRV claims no group id");
}

#[tokio::test]
async fn txt_follows_its_url_and_claims_its_id() {
    let issuer = Identity::generate().unwrap();
    let base = serve(signed(&issuer, vec![research()])).await;
    let resolver = Arc::new(InMemoryResolver::new().with_txt(
        "agentspaces.corp.example",
        &[
            &format!("url={base}/.well-known/agentspaces/beacon.json"),
            "id=aspace://zIgnoredSecond",
            "id=x",
        ],
    ));
    let follower = UrlLocator::new(vec![], local()).unwrap();
    let txt = TxtLocator::new(
        resolver.clone(),
        DomainFinder::of(["Corp.Example."]),
        follower.clone(),
    );
    let hint = txt.locate(&by_name()).await.unwrap();
    assert_eq!(hint.endpoints.len(), 2);
    assert_eq!(
        hint.group_id.as_deref(),
        Some("zIgnoredSecond"),
        "the TXT id claim, first of its key"
    );
    assert_eq!(
        hint.ttl,
        Duration::from_secs(120),
        "the shorter of 5 min and the document's"
    );

    let none = TxtLocator::new(resolver, DomainFinder::none(), follower)
        .locate(&by_name())
        .await
        .unwrap();
    assert!(
        none.is_empty() && none.evidence.starts_with("dns-txt: no domain"),
        "{}",
        none.evidence
    );
}

#[tokio::test]
async fn dns_sd_takes_its_groups_instances_and_skips_others() {
    let resolver = Arc::new(
        InMemoryResolver::new()
            .with_ptr(
                "_agentspaces._tcp.corp.example",
                "research._agentspaces._tcp.corp.example",
            )
            .with_ptr(
                "_agentspaces._tcp.corp.example",
                "payroll._agentspaces._tcp.corp.example",
            )
            .with_txt(
                "research._agentspaces._tcp.corp.example",
                &[
                    "group=Research",
                    "scheme=tcp",
                    &format!("id=aspace://{ID}"),
                    "region=east",
                ],
            )
            .with_srv(
                "research._agentspaces._tcp.corp.example",
                0,
                0,
                7500,
                "seed-a.corp.example",
            )
            .with_txt("payroll._agentspaces._tcp.corp.example", &["group=payroll"])
            .with_srv(
                "payroll._agentspaces._tcp.corp.example",
                0,
                0,
                7500,
                "pay.corp.example",
            ),
    );
    let follower = UrlLocator::new(vec![], local()).unwrap();
    let mine = DnsSdLocator::new(
        resolver.clone(),
        DomainFinder::of(["corp.example"]),
        false,
        follower.clone(),
    );
    let hint = mine.locate(&by_name()).await.unwrap();
    assert_eq!(
        hint.endpoints.iter().map(|e| e.key()).collect::<Vec<_>>(),
        ["tcp://seed-a.corp.example:7500"]
    );
    assert_eq!(hint.group_id.as_deref(), Some(ID));
    assert_eq!(hint.parameters["region"], "east");
    assert!(!hint.parameters.contains_key("group"));
    assert!(
        hint.evidence
            .contains("payroll._agentspaces._tcp.corp.example skipped (group payroll)")
    );

    let any = DnsSdLocator::new(resolver, DomainFinder::of(["corp.example"]), true, follower);
    assert_eq!(any.locate(&by_name()).await.unwrap().endpoints.len(), 2);
}

#[tokio::test]
async fn kubernetes_names_the_headless_service_port_and_udp_dials_dtls() {
    let resolver = Arc::new(InMemoryResolver::new().with_srv(
        "_aspace._udp.seeds.fleet.svc.cluster.local",
        0,
        0,
        7600,
        "pod-0.seeds",
    ));
    let k8s = K8sLocator::new(
        resolver.clone(),
        "seeds",
        Some("fleet"),
        None,
        None,
        Some("udp"),
        None,
    )
    .unwrap();
    assert_eq!(
        k8s.locate(&by_name()).await.unwrap().endpoints[0].key(),
        "dtls://pod-0.seeds:7600"
    );
    assert!(
        K8sLocator::new(resolver, "seeds", None, None, None, Some("sctp"), None)
            .unwrap_err()
            .0
            .contains("'tcp' or 'udp'")
    );
}

#[test]
fn the_domain_finder_reads_the_variable_and_resolv_conf_and_normalizes() {
    let dir = std::env::temp_dir().join(format!("aspace-resolv-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let conf = dir.join("resolv.conf");
    std::fs::write(&conf, "nameserver 10.0.0.1\nsearch corp.example. LOCAL lab.example\ndomain corp.example\n\tsearch tabbed.example\n").unwrap();
    let auto = DomainFinder::auto().with_sources(&conf, Some("env.example, Corp.Example"));
    // Java trims a line before it matches "search ", so an indented line counts.
    assert_eq!(
        auto.domains(),
        [
            "env.example",
            "corp.example",
            "lab.example",
            "tabbed.example"
        ]
    );
    assert_eq!(
        DomainFinder::from_setting(Some(&["auto".to_owned()]))
            .with_sources(&conf, None)
            .domains(),
        ["corp.example", "lab.example", "tabbed.example"]
    );
    assert_eq!(
        DomainFinder::from_setting(Some(&["one.example".to_owned(), "auto".to_owned()])).domains(),
        ["one.example"]
    );
    assert!(DomainFinder::from_setting(Some(&[])).domains().is_empty());
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn assembly_builds_the_named_locators_and_refuses_what_java_refuses() {
    let resolver = Arc::new(InMemoryResolver::new());
    let settings = BootstrapSettings {
        url: Some(vec![
            "https://beacon.example/.well-known/agentspaces/beacon.json".into(),
        ]),
        dns_srv: Some("_aspace._tcp.seeds.example".into()),
        k8s: Some(K8sSettings {
            service: Some("seeds".into()),
            ..K8sSettings::default()
        }),
        ..BootstrapSettings::default()
    };
    let chain = assemble(&settings, &["tls://seed:7500".to_owned()], resolver.clone()).unwrap();
    let names: Vec<&str> = chain.locators().iter().map(|l| l.name()).collect();
    assert_eq!(
        names,
        ["seeds", "dns-sd", "dns-txt", "dns-srv", "k8s", "url"]
    );

    let unknown = BootstrapSettings {
        order: Some(vec!["seeds".into(), "carrier-pigeon".into()]),
        ..BootstrapSettings::default()
    };
    assert!(
        assemble(&unknown, &[], resolver.clone())
            .unwrap_err()
            .0
            .contains("carrier-pigeon")
    );
    let dns_id = BootstrapSettings {
        accept_group_id_from: Some(vec!["dns-txt".into()]),
        ..BootstrapSettings::default()
    };
    assert!(
        assemble(&dns_id, &[], resolver.clone())
            .unwrap_err()
            .0
            .contains("insecure-group-id")
    );
    let allowed = BootstrapSettings {
        insecure_group_id: Some(true),
        ..dns_id
    };
    assert!(assemble(&allowed, &[], resolver).is_ok());
}
