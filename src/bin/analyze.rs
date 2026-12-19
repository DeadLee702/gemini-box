use gemini_box::{analyze_incident, esperanto};
use std::env;

fn main() {
    let args: Vec<String> = env::args().collect();

    if args.get(1).is_some_and(|arg| arg == "--validate-message") {
        let Some(path) = args.get(2) else {
            eprintln!("Usage: analyze --validate-message <message.json>");
            std::process::exit(1);
        };
        let bytes = match std::fs::read(path) {
            Ok(bytes) => bytes,
            Err(error) => {
                eprintln!("Error reading Esperanto message: {error}");
                std::process::exit(2);
            }
        };
        let message: serde_json::Value = match serde_json::from_slice(&bytes) {
            Ok(message) => message,
            Err(error) => {
                eprintln!("Invalid Esperanto JSON: {error}");
                std::process::exit(2);
            }
        };
        if let Err(error) = esperanto::validate_message(&message) {
            eprintln!("Invalid Esperanto message: {error}");
            std::process::exit(2);
        }
        println!("VALID: Z3 Esperanto v1 message");
        return;
    }

    if args.len() < 2 {
        eprintln!("Usage: analyze <path-to-incident.evkp> [<path-to-incident.evkp> ...]");
        eprintln!();
        eprintln!("Example:");
        eprintln!("  analyze test/incident_7f3a.evkp");
        eprintln!("  analyze test/incident_*.evkp");
        std::process::exit(1);
    }

    let mut results = Vec::new();

    for file_path in &args[1..] {
        match analyze_incident(file_path) {
            Ok(analysis) => {
                results.push(analysis);
            }
            Err(e) => {
                eprintln!("Error analyzing {}: {}", file_path, e);
                std::process::exit(1);
            }
        }
    }

    match serde_json::to_string_pretty(&results) {
        Ok(json) => println!("{}", json),
        Err(e) => {
            eprintln!("Error serializing results: {}", e);
            std::process::exit(1);
        }
    }
}
