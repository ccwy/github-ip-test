//! GitHub 优选 IP 真测：带 SNI 做 TLS 握手 + HTTP 请求，淘汰 ping 通但打不开的 IP。
//! 用法：github-ip-test [域名，默认 github.com]
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// 候选获取：①系统 DNS 解析 ②DoH 多源解析（阿里/腾讯/Cloudflare/Google）
/// ③GitHub 官方 IP 段展开采样。三路合并去重。
fn gather_candidates(host: &str) -> Vec<String> {
    use std::collections::BTreeSet;
    let mut set: BTreeSet<String> = BTreeSet::new();
    // ① 系统 DNS
    if let Ok(addrs) = format!("{host}:443").to_socket_addrs() {
        for a in addrs {
            if a.is_ipv4() {
                set.insert(a.ip().to_string());
            }
        }
    }
    // ② DoH 多源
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
    // ③ GitHub 官方段展开（github.com 所在段采样）
    if host == "github.com" || host.ends_with(".github.com") {
        for base in ["140.82.112", "140.82.113", "140.82.114", "140.82.121"] {
            for last in [3u8, 4, 5, 6] {
                set.insert(format!("{base}.{last}"));
            }
        }
    }
    set.into_iter().collect()
}

/// 极简 HTTPS GET（DoH 用，JSON 接口）。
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

/// 从 DoH JSON 里抠 IPv4。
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

fn run_test(host: &str) -> String {
    let host = host.to_string();
    let roots = rustls::RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let config = Arc::new(
        rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth(),
    );
    let candidates = gather_candidates(&host);
    let mut out = format!("获取候选 {} 个 IP（TLS+SNI+HTTP 两轮真测）\n\n", candidates.len());
    let handles: Vec<_> = candidates
        .iter()
        .map(|ip| {
            let ip = ip.to_string();
            let host = host.clone();
            let config = config.clone();
            std::thread::spawn(move || {
                let r = test_ip(&ip, &host, &config);
                (ip, r)
            })
        })
        .collect();
    let mut ok: Vec<(String, f64)> = Vec::new();
    let mut bad: Vec<(String, String)> = Vec::new();
    for h in handles {
        let (ip, r) = h.join().unwrap();
        match r {
            Ok(ms) => ok.push((ip, ms)),
            Err(e) => bad.push((ip, e)),
        }
    }
    ok.sort_by(|a, b| a.1.partial_cmp(&b.1).unwrap());
    out.push_str("=== 可用（按耗时）===\n");
    for (ip, ms) in &ok {
        out.push_str(&format!("{ip:18} {ms:7.0} ms\n"));
    }
    out.push_str("\n=== 不可用 ===\n");
    for (ip, e) in &bad {
        out.push_str(&format!("{ip:18} {e}\n"));
    }
    if let Some((ip, ms)) = ok.first() {
        out.push_str(&format!("\n最优: {ip} ({ms:.0} ms)\n\n手动加 hosts（二选一）:\n"));
        out.push_str("1) 记事本管理员打开 C:\\Windows\\System32\\drivers\\etc\\hosts，末尾加一行:\n");
        out.push_str(&format!("   {ip} {host}\n"));
        out.push_str("2) PowerShell（管理员）执行:\n");
        out.push_str(&format!("   Add-Content C:\\Windows\\System32\\drivers\\etc\\hosts '{ip} {host}'\n"));
        out.push_str("加完执行 ipconfig /flushdns 刷新缓存。\n");
        out.push_str("\n注意：api.github.com、objects.githubusercontent.com、github.githubassets.com 等也要分别测、分别写 hosts。\n");
    }
    out
}

struct App {
    host: String,
    result: std::sync::Arc<std::sync::Mutex<String>>,
    running: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

impl eframe::App for App {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        ctx.request_repaint_after(Duration::from_millis(300));
        egui::CentralPanel::default().show(ctx, |ui| {
            ui.heading("GitHub 优选 IP 真测");
            ui.horizontal(|ui| {
                ui.label("域名:");
                ui.text_edit_singleline(&mut self.host);
                let running = self.running.load(std::sync::atomic::Ordering::SeqCst);
                if ui.add_enabled(!running, egui::Button::new(if running { "测试中…" } else { "开始测试" })).clicked() {
                    let host = self.host.clone();
                    let result = self.result.clone();
                    let running = self.running.clone();
                    running.store(true, std::sync::atomic::Ordering::SeqCst);
                    *result.lock().unwrap() = "获取候选并真测中…".into();
                    std::thread::spawn(move || {
                        let text = run_test(&host);
                        *result.lock().unwrap() = text;
                        running.store(false, std::sync::atomic::Ordering::SeqCst);
                    });
                }
                if ui.button("复制全部结果").clicked() {
                    ctx.copy_text(self.result.lock().unwrap().clone());
                }
            });
            ui.separator();
            egui::ScrollArea::vertical().show(ui, |ui| {
                let text = self.result.lock().unwrap().clone();
                ui.add(egui::TextEdit::multiline(&mut text.as_str()).desired_width(f32::INFINITY).font(egui::TextStyle::Monospace));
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
            Ok(Box::new(App {
                host: "github.com".into(),
                result: Default::default(),
                running: Default::default(),
            }))
        }),
    )
}
