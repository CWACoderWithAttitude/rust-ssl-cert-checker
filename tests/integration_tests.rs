extern crate hello_remote_world;
use hello_remote_world::{get_default_hosts, read_hosts_from_file, check_cert_to_file};
use std::fs;
use std::path::Path;

#[test]
fn test_get_default_hosts() {
    let hosts = get_default_hosts();
    assert!(!hosts.is_empty());
    assert_eq!(hosts.len(), 8);
    assert!(hosts.contains(&"www.github.com".to_string()));
    assert!(hosts.contains(&"github.com".to_string()));
    assert!(hosts.contains(&"www.baloise.de".to_string()));
}

#[test]
fn test_read_hosts_from_file_success() {
    // Create a temporary test file
    let test_file = "test_hosts.txt";
    let content = "example.com\ntest.org\n# This is a comment\n\ngoogle.com\n";
    fs::write(test_file, content).expect("Failed to write test file");

    let result = read_hosts_from_file(test_file);
    assert!(result.is_ok());
    
    let hosts = result.unwrap();
    assert_eq!(hosts.len(), 3);
    assert_eq!(hosts[0], "example.com");
    assert_eq!(hosts[1], "test.org");
    assert_eq!(hosts[2], "google.com");

    // Clean up
    fs::remove_file(test_file).ok();
}

#[test]
fn test_read_hosts_from_file_with_comments_and_empty_lines() {
    let test_file = "test_hosts_comments.txt";
    let content = "# Header comment\nexample.com\n\n# Another comment\ntest.org\n\n\n# Final comment\ngoogle.com\n";
    fs::write(test_file, content).expect("Failed to write test file");

    let result = read_hosts_from_file(test_file);
    assert!(result.is_ok());
    
    let hosts = result.unwrap();
    assert_eq!(hosts.len(), 3);
    assert!(hosts.contains(&"example.com".to_string()));
    assert!(hosts.contains(&"test.org".to_string()));
    assert!(hosts.contains(&"google.com".to_string()));

    // Clean up
    fs::remove_file(test_file).ok();
}

#[test]
fn test_read_hosts_from_file_nonexistent() {
    let result = read_hosts_from_file("nonexistent_file.txt");
    assert!(result.is_err());
}

#[test]
fn test_read_hosts_from_file_empty_file() {
    let test_file = "test_empty_hosts.txt";
    fs::write(test_file, "").expect("Failed to write test file");

    let result = read_hosts_from_file(test_file);
    assert!(result.is_ok());
    
    let hosts = result.unwrap();
    assert_eq!(hosts.len(), 0);

    // Clean up
    fs::remove_file(test_file).ok();
}

#[test]
fn test_read_hosts_from_file_only_comments() {
    let test_file = "test_comments_only.txt";
    let content = "# Comment 1\n# Comment 2\n# Comment 3\n";
    fs::write(test_file, content).expect("Failed to write test file");

    let result = read_hosts_from_file(test_file);
    assert!(result.is_ok());
    
    let hosts = result.unwrap();
    assert_eq!(hosts.len(), 0);

    // Clean up
    fs::remove_file(test_file).ok();
}

#[test]
fn test_read_hosts_from_file_whitespace_handling() {
    let test_file = "test_whitespace.txt";
    let content = "  example.com  \n\t test.org \t\n   google.com   \n";
    fs::write(test_file, content).expect("Failed to write test file");

    let result = read_hosts_from_file(test_file);
    assert!(result.is_ok());
    
    let hosts = result.unwrap();
    assert_eq!(hosts.len(), 3);
    assert_eq!(hosts[0], "example.com");
    assert_eq!(hosts[1], "test.org");
    assert_eq!(hosts[2], "google.com");

    // Clean up
    fs::remove_file(test_file).ok();
}

#[test]
fn test_check_cert_to_file_creates_file() {
    let test_hosts = vec!["invalid-host-for-testing.invalid"];
    let output_file = "test_output.csv";
    
    // Ensure file doesn't exist before test
    if Path::new(output_file).exists() {
        fs::remove_file(output_file).ok();
    }

    let result = check_cert_to_file(&test_hosts, output_file);
    
    // The function should complete (even with SSL errors for invalid hosts)
    assert!(result.is_ok());
    
    // Check if file was created
    assert!(Path::new(output_file).exists());
    
    // Check file content has header
    let content = fs::read_to_string(output_file).expect("Failed to read output file");
    assert!(content.contains("Host;Not Before;Not After;Common Name;Organization"));
    assert!(content.contains("invalid-host-for-testing.invalid"));

    // Clean up
    fs::remove_file(output_file).ok();
}

#[test]
fn test_check_cert_to_file_empty_hosts() {
    let test_hosts: Vec<&str> = vec![];
    let output_file = "test_empty_output.csv";
    
    // Ensure file doesn't exist before test
    if Path::new(output_file).exists() {
        fs::remove_file(output_file).ok();
    }

    let result = check_cert_to_file(&test_hosts, output_file);
    assert!(result.is_ok());
    
    // Check if file was created
    assert!(Path::new(output_file).exists());
    
    // Check file content only has header
    let content = fs::read_to_string(output_file).expect("Failed to read output file");
    let lines: Vec<&str> = content.trim().split('\n').collect();
    assert_eq!(lines.len(), 1); // Only header
    assert_eq!(lines[0], "Host;Not Before;Not After;Common Name;Organization");

    // Clean up
    fs::remove_file(output_file).ok();
}

#[test] 
fn test_check_cert_to_file_invalid_path() {
    let test_hosts = vec!["example.com"];
    let output_file = "/invalid/path/that/does/not/exist/output.csv";
    
    let result = check_cert_to_file(&test_hosts, output_file);
    assert!(result.is_err());
}
