//! GitHub 优选 IP 真测：带 SNI 做 TLS 握手 + HTTP 请求，淘汰 ping 通但打不开的 IP。
//! 用法：github-ip-test [域名，默认 github.com]
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::{Duration, Instant};

const CANDIDATES: &[&str] = &[
    "140.82.112.3", "140.82.112.4", "140.82.113.3", "140.82.113.4",
    "140.82.114.3", "140.82.114.4", "140.82.121.3", "140.82.121.4",
    "20.205.243.166", "20.27.177.113", "20.87.245.0", "20.200.245.247",
    "20.248.137.48", "20.207.73.82", "20.233.83.145", "20.201.28.151",
    "52.74.223.119", "52.192.72.89", "54.169.195.247", "13.250.177.223",
    "13.229.188.59", "52.76.191.232", "54.251.168.42", "18.139.195.168",
    "20.254.169.2", "20.241.226.252", "20.175.192.147", "20.199.39.232",
];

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

fn main() {
    let host = std::env::args().nth(1).unwrap_or_else(|| "github.com".into());
    let roots = rustls::RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let config = Arc::new(
        rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth(),
    );
    println!("真测 {host} 候选 {} 个 IP（TLS+SNI+HTTP，两轮）…\n", CANDIDATES.len());
    let handles: Vec<_> = CANDIDATES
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
    println!("=== 可用（按耗时）===");
    for (ip, ms) in &ok {
        println!("{ip:18} {ms:7.0} ms");
    }
    println!("\n=== 不可用 ===");
    for (ip, e) in &bad {
        println!("{ip:18} {e}");
    }
    if let Some((ip, ms)) = ok.first() {
        println!("\n最优: {ip} ({ms:.0} ms)\nhosts 写法:\n{ip} {host}");
        println!("\n注意：api.github.com、objects.githubusercontent.com、github.githubassets.com 等也要分别测、分别写 hosts。");
    }
}
