#![windows_subsystem = "windows"]
//! GitHub 优选 IP 真测：带 SNI 做 TLS 握手 + HTTP 请求，淘汰 ping 通但打不开的 IP。
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const DOMAINS: &[&str] = &[
    "github.com",
    "api.github.com",
    "objects.githubusercontent.com",
    "raw.githubusercontent.com",
    "github.githubassets.com",
    "codeload.github.com",
];

fn gather_candidates(host: &str) -> Vec<String> {
    use std::collections::BTreeSet;
    let mut set: BTreeSet<String> = BTreeSet::new();
    if let Ok(addrs) = format!("{host}:443").to_socket_addrs() {
        for a in addrs {
            if a.is_ipv4() {
                set.insert(a.ip().to_string());
            }
        }
    }
    let doh = [
        format!("https://dns.alidns.com/resolve?name={host}&type=A"),
        format!("https://doh.pub/dns-query?name={host}&type=A"),
        format!("https://cloudflare-dns.com/dns-query?name={host}&type=A"),
        format!("https://dns.google/resolve?name={host}&type=A"),
    ];
    for url in doh {
        if let Some(body) = https_get(&url) {
            for ip in extract_ips(&body) {
                set.insert(ip);
            }
        }
    }
    if host == "github.com" || host.ends_with(".github.com") {
        for base in ["140.82.112", "140.82.113", "140.82.114", "140.82.121"] {
            for last in [3u8, 4, 5, 6] {
                set.insert(format!("{base}.{last}"));
            }
        }
    }
    set.into_iter().collect()
}

fn https_get(url: &str) -> Option<String> {
    let rest = url.strip_prefix("https://")?;
    let (host, path) = rest.split_once('/')?;
    let roots = rustls::RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let config = Arc::new(
        rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth(),
    );
    let addr = format!("{host}:443").to_socket_addrs().ok()?.next()?;
    let mut tcp = TcpStream::connect_timeout(&addr, Duration::from_secs(5)).ok()?;
    tcp.set_read_timeout(Some(Duration::from_secs(5))).ok();
    let server_name = rustls::pki_types::ServerName::try_from(host.to_string()).ok()?;
    let mut conn = rustls::ClientConnection::new(config, server_name).ok()?;
    let mut tls = rustls::Stream::new(&mut conn, &mut tcp);
    tls.write_all(
        format!("GET /{path} HTTP/1.1\r\nHost: {host}\r\nAccept: application/dns-json\r\nConnection: close\r\n\r\n")
            .as_bytes(),
    )
    .ok()?;
    let mut buf = String::new();
    tls.read_to_string(&mut buf).ok()?;
    Some(buf)
}

fn extract_ips(body: &str) -> Vec<String> {
    let mut out = Vec::new();
    for part in body.split('"') {
        let p: Vec<&str> = part.split('.').collect();
        if p.len() == 4 && p.iter().all(|x| !x.is_empty() && x.chars().all(|c| c.is_ascii_digit())) {
            out.push(part.to_string());
        }
    }
    out
}

fn test_ip(ip: &str, host: &str, config: &Arc<rustls::ClientConfig>) -> Result<f64, String> {
    let mut total = 0f64;
    for _ in 0..2 {
        let t0 = Instant::now();
        let addr = format!("{ip}:443")
            .to_socket_addrs()
            .map_err(|e| e.to_string())?
            .next()
            .ok_or("无地址")?;
        let mut tcp = TcpStream::connect_timeout(&addr, Duration::from_secs(5))
            .map_err(|e| format!("连接失败: {e}"))?;
        tcp.set_read_timeout(Some(Duration::from_secs(5))).ok();
        tcp.set_write_timeout(Some(Duration::from_secs(5))).ok();
        let server_name = rustls::pki_types::ServerName::try_from(host.to_string())
            .map_err(|e| e.to_string())?;
        let mut conn = rustls::ClientConnection::new(config.clone(), server_name)
            .map_err(|e| e.to_string())?;
        let mut tls = rustls::Stream::new(&mut conn, &mut tcp);
        tls.write_all(format!("HEAD / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n").as_bytes())
            .map_err(|e| format!("TLS/发送失败: {e}"))?;
        let mut buf = [0u8; 128];
        let n = tls.read(&mut buf).map_err(|e| format!("读取失败: {e}"))?;
        let resp = String::from_utf8_lossy(&buf[..n]);
        if !resp.contains("HTTP/") {
            return Err(format!("无HTTP响应: {:?}", &resp[..resp.len().min(40)]));
        }
        total += t0.elapsed().as_secs_f64() * 1000.0;
    }
    Ok(total / 2.0)
}

/// 单域名测试，返回 (明细, 最优IP)。
fn run_one(host: &str) -> (String, Option<String>) {
    let roots = rustls::RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let config = Arc::new(
        rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth(),
    );
    let candidates = gather_candidates(host);
    let handles: Vec<_> = candidates
        .iter()
        .map(|ip| {
            let ip = ip.clone();
            let host = host.to_string();
            let config = config.clone();
            std::thread::spawn(move || {
                let r = test_ip(&ip, &host, &config);
                (ip, r)
            })
        })
        .collect();
    let mut ok: Vec<(String, f64)> = Vec::new();
    let mut bad = 0usize;
    for h in handles {
        let (ip, r) = h.join().unwrap();
        match r {
            Ok(ms) => ok.push((ip, ms)),
            Err(_) => bad += 1,
        }
    }
    ok.sort_by(|a, b| a.1.partial_cmp(&b.1).unwrap());
    let mut out = format!("【{host}】候选 {} 个，可用 {} 个，不可用 {} 个\n", candidates.len(), ok.len(), bad);
    for (ip, ms) in ok.iter().take(5) {
        out.push_str(&format!("  {ip:18} {ms:7.0} ms\n"));
    }
    let best = ok.first().map(|(ip, _)| ip.clone());
    (out, best)
}

struct App {
    detail: Arc<Mutex<String>>,
    hosts_text: Arc<Mutex<String>>,
    running: Arc<AtomicBool>,
}

impl eframe::App for App {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        ctx.request_repaint_after(Duration::from_millis(300));
        egui::CentralPanel::default().show(ctx, |ui| {
            ui.heading("GitHub 优选 IP 真测");
            ui.horizontal(|ui| {
                let running = self.running.load(Ordering::SeqCst);
                let btn = egui::Button::new(
                    egui::RichText::new(if running { "测试中…" } else { "开始测试（6 个域名）" })
                        .color(egui::Color32::WHITE)
                        .size(16.0),
                )
                .fill(egui::Color32::from_rgb(30, 110, 220));
                if ui.add_enabled(!running, btn).clicked() {
                    let detail = self.detail.clone();
                    let hosts_text = self.hosts_text.clone();
                    let running = self.running.clone();
                    running.store(true, Ordering::SeqCst);
                    *detail.lock().unwrap() = "获取候选并真测中…".into();
                    hosts_text.lock().unwrap().clear();
                    std::thread::spawn(move || {
                        let mut all_detail = String::new();
                        let mut hosts_lines = String::new();
                        for host in DOMAINS {
                            let (d, best) = run_one(host);
                            all_detail.push_str(&d);
                            all_detail.push('\n');
                            *detail.lock().unwrap() = all_detail.clone();
                            if let Some(ip) = best {
                                hosts_lines.push_str(&format!("{ip} {host}\n"));
                                *hosts_text.lock().unwrap() = hosts_lines.clone();
                            }
                        }
                        running.store(false, Ordering::SeqCst);
                    });
                }
                let copy_btn = egui::Button::new(
                    egui::RichText::new("复制 hosts 结果").color(egui::Color32::WHITE).size(16.0),
                )
                .fill(egui::Color32::from_rgb(30, 150, 70));
                if ui.add(copy_btn).clicked() {
                    ctx.copy_text(self.hosts_text.lock().unwrap().clone());
                }
            });
            ui.separator();
            ui.label(egui::RichText::new("优选结果（复制后粘贴到 hosts 末尾）:").strong().size(15.0));
            let mut hosts = self.hosts_text.lock().unwrap().clone();
            ui.add(
                egui::TextEdit::multiline(&mut hosts)
                    .desired_width(f32::INFINITY)
                    .desired_rows(7)
                    .font(egui::TextStyle::Monospace),
            );
            ui.label(
                egui::RichText::new("手动修改: 记事本管理员打开 C:\\Windows\\System32\\drivers\\etc\\hosts 粘贴；或 PowerShell（管理员）逐行 Add-Content；加完 ipconfig /flushdns")
                    .color(egui::Color32::DARK_GRAY)
                    .size(13.0),
            );
            ui.separator();
            ui.label(egui::RichText::new("测试明细:").strong().size(15.0));
            egui::ScrollArea::vertical().show(ui, |ui| {
                let text = self.detail.lock().unwrap().clone();
                ui.label(egui::RichText::new(text).monospace().size(14.0));
            });
        });
    }
}

fn setup_chinese_font(ctx: &egui::Context) {
    for path in [r"C:\Windows\Fonts\msyh.ttc", r"C:\Windows\Fonts\simhei.ttf", r"C:\Windows\Fonts\simsun.ttc"] {
        if let Ok(data) = std::fs::read(path) {
            let mut fonts = egui::FontDefinitions::default();
            fonts.font_data.insert("cjk".into(), egui::FontData::from_owned(data).into());
            for family in [egui::FontFamily::Proportional, egui::FontFamily::Monospace] {
                fonts.families.entry(family).or_default().insert(0, "cjk".into());
            }
            ctx.set_fonts(fonts);
            return;
        }
    }
}

fn main() -> eframe::Result<()> {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default().with_inner_size([900.0, 600.0]).with_title("GitHub 优选 IP 真测"),
        ..Default::default()
    };
    eframe::run_native(
        "GitHub 优选 IP 真测",
        options,
        Box::new(|cc| {
            setup_chinese_font(&cc.egui_ctx);
            cc.egui_ctx.set_visuals(egui::Visuals::light());
            Ok(Box::new(App {
                detail: Default::default(),
                hosts_text: Default::default(),
                running: Default::default(),
            }))
        }),
    )
}
