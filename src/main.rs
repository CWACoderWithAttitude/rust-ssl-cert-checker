/*--------------------------------------------------------------------------------------------------------------
 * Copyright (c) Microsoft Corporation. All rights reserved.
 * Licensed under the MIT License. See https://go.microsoft.com/fwlink/?linkid=2090316 for license information.
 *-------------------------------------------------------------------------------------------------------------*/
/* 
fn main() {
    let name = "VS Code Remote - Containers";
    println!("Hello, {}!", name);
}
*/
// https://doc.rust-lang.org/cargo/commands/cargo-add.html
extern crate checkssl;
use checkssl::CheckSSL;
use std::fs::File;
use std::io::{Write, BufRead, BufReader};

fn main() {
    let name = "Rust SSL CertChecker";
    println!("Hello, {}!", name);

    // Read hosts from file, fallback to hardcoded list if file doesn't exist
    let hosts = match read_hosts_from_file("hosts.txt") {
        Ok(hosts) => hosts,
        Err(e) => {
            eprintln!("Warning: Could not read hosts.txt ({}), using default hosts", e);
            get_default_hosts()
        }
    };
    
    // Convert Vec<String> to Vec<&str> for the check_cert function
    let host_refs: Vec<&str> = hosts.iter().map(|s| s.as_str()).collect();
    match check_cert_to_file(&host_refs, "certificates.csv") {
        Ok(_) => println!("Certificate data written to certificates.csv"),
        Err(e) => eprintln!("Error processing certificates: {}", e),
    }
}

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
    // Create or open the CSV file
    let mut file = File::create(output_file)?;
    
    // Write CSV header
    writeln!(file, "Host;Not Before;Not After;Common Name;Organization")?;
    
    for &host in hosts {
        match CheckSSL::from_domain(host) {
            Ok(certificate) => {
                let not_before = certificate.intermediate.not_before;
                let not_after = certificate.intermediate.not_after;
                let common_name = &certificate.intermediate.common_name;
                let organization = &certificate.intermediate.organization;
                
                // Write to CSV file
                writeln!(file, "{};{};{};{};{}", 
                    host, not_before, not_after, common_name, organization)?;
            },
            Err(e) => {
                eprintln!("Error retrieving certificate for {}: {}", host, e);
                // Write error to CSV as well
                writeln!(file, "{};ERROR;ERROR;ERROR;ERROR", host)?;
            },
        }
    }
    
    Ok(())
}
