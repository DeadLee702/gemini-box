use gemini_box::{analyze_incident, esperanto};
use std::env;

fn verify_esperanto(args: &[String]) -> Result<(), String> {
    if args.len() != 11
        || args[3] != "--evidence"
        || args[5] != "--origin"
        || args[7] != "--key-id"
        || args[9] != "--public-key-hex"
    {
        return Err(
            "Usage: analyze --verify-message <message.json> --evidence <file> --origin <component> --key-id <id> --public-key-hex <hex>".to_string(),
        );
    }

    let message_bytes = std::fs::read(&args[2]).map_err(|error| error.to_string())?;
    let message = esperanto::parse_message_json(&message_bytes)?;
    let evidence = std::fs::read(&args[4]).map_err(|error| error.to_string())?;
    let key = esperanto::verifying_key_from_hex(&args[10])?;
    esperanto::verify_message(&message, &evidence, &args[6], &args[8], &key)?;
    Ok(())
}

fn main() {
    let args: Vec<String> = env::args().collect();

    if args.get(1).is_some_and(|arg| arg == "--verify-message") {
        match verify_esperanto(&args) {
            Ok(()) => println!("VERIFIED: signed Z3 Esperanto v1 message and evidence"),
            Err(error) => {
                eprintln!("Esperanto verification failed: {error}");
                std::process::exit(2);
            }
        }
        return;
    }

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
        let message = match esperanto::parse_message_json(&bytes) {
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
        println!("STRUCTURE VALID: Z3 Esperanto v1 message (signature not verified)");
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
