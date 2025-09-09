// Re-export functions from main for testing purposes
//extern crate checkssl;
//use checkssl::CheckSSL;
use std::fs::File;
use std::io::{Write, BufRead, BufReader};
use openssl::ssl::{SslConnector, SslMethod};
use std::net::TcpStream;

pub fn get_default_hosts() -> Vec<String> {
    vec![
        "www.baloise.de".to_string(),
        "www.heise.de".to_string(),
        "www.github.com".to_string(),
        "www.gitlab.com".to_string(),
        "github.com".to_string(),
        "siemens.de".to_string(),
        "cwacoderwithattitiude.github.io".to_string(),
        "primevideo.com".to_string()
    ]
}

pub fn read_hosts_from_file(filename: &str) -> std::io::Result<Vec<String>> {
    let file = File::open(filename)?;
    let reader = BufReader::new(file);
    let mut hosts = Vec::new();
    
    for line in reader.lines() {
        let line = line?;
        let trimmed = line.trim();
        if !trimmed.is_empty() && !trimmed.starts_with('#') {
            hosts.push(trimmed.to_string());
        }
    }
    
    Ok(hosts)
}

pub fn check_cert_to_file(hosts: &[&str], output_file: &str) -> std::io::Result<()> {
    let mut file = File::create(output_file)?;
    writeln!(file, "Host;Not Before;Not After;Common Name;Organization")?;

    let connector = SslConnector::builder(SslMethod::tls()).unwrap().build();

    for &host in hosts {
        let addr = format!("{}:443", host);
        match TcpStream::connect(&addr) {
            Ok(stream) => {
                match connector.connect(host, stream) {
                    Ok(ssl_stream) => {
                        let cert = ssl_stream.ssl().peer_certificate();
                        if let Some(cert) = cert {
                            let not_before = cert.not_before().to_string();
                            let not_after = cert.not_after().to_string();
                            let common_name = cert.subject_name()
                                .entries_by_nid(openssl::nid::Nid::COMMONNAME)
                                .next()
                                .and_then(|e| e.data().as_utf8().ok())
                                .map(|s| s.to_string())
                                .unwrap_or_else(|| "".to_string());
                            let organization = cert.subject_name()
                                .entries_by_nid(openssl::nid::Nid::ORGANIZATIONNAME)
                                .next()
                                .and_then(|e| e.data().as_utf8().ok())
                                .map(|s| s.to_string())
                                .unwrap_or_else(|| "".to_string());
                            writeln!(file, "{};{};{};{};{}", host, not_before, not_after, common_name, organization)?;
                        } else {
                            writeln!(file, "{};NO CERT;NO CERT;NO CERT;NO CERT", host)?;
                        }
                    }
                    Err(e) => {
                        eprintln!("SSL error for {}: {}", host, e);
                        writeln!(file, "{};SSL ERROR;SSL ERROR;SSL ERROR;SSL ERROR", host)?;
                    }
                }
            }
            Err(e) => {
                eprintln!("TCP error for {}: {}", host, e);
                writeln!(file, "{};TCP ERROR;TCP ERROR;TCP ERROR;TCP ERROR", host)?;
            }
        }
    }

    Ok(())
}