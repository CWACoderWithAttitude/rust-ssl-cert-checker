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
use std::io::Write;

fn main() {
    let name = "Rust SSL CertChecker";
    println!("Hello, {}!", name);

    let hosts: [&str; 8] = ["www.baloise.de", "www.heise.de", "www.github.com", "www.gitlab.com", "github.com", "siemens.de", "cwacoderwithattitiude.github.io", "primevideo.com"];
    check_cert(&hosts);

}

fn check_cert(hosts: &[&str]) {
    // Create or open the CSV file
    let mut file = match File::create("certificates.csv") {
        Ok(file) => file,
        Err(e) => {
            eprintln!("Error creating CSV file: {}", e);
            return;
        }
    };
    
    // Write CSV header
    if let Err(e) = writeln!(file, "Host;Not Before;Not After;Common Name;Organization") {
        eprintln!("Error writing CSV header: {}", e);
        return;
    }
    
    for &host in hosts {
        match CheckSSL::from_domain(host) {
            Ok(certificate) => {
                let not_before = certificate.intermediate.not_before;
                let not_after = certificate.intermediate.not_after;
                let common_name = &certificate.intermediate.common_name;
                let organization = &certificate.intermediate.organization;
                
                //println!("Certificate for {}: valid from {} to {}", host, not_before, not_after);
                
                // Write to CSV file
                if let Err(e) = writeln!(file, "{};{};{};{};{}", 
                    host, not_before, not_after, common_name, organization) {
                    eprintln!("Error writing to CSV file: {}", e);
                }
            },
            Err(e) => {
                eprintln!("Fehler beim Abrufen des Zertifikats: {}", e);
                // Write error to CSV as well
                if let Err(write_err) = writeln!(file, "{};ERROR;ERROR;ERROR;ERROR", host) {
                    eprintln!("Error writing error to CSV file: {}", write_err);
                }
            },
        }
    }
    
    println!("Certificate data written to certificates.csv");
}
