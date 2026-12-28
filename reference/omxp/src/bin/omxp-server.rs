//! A domain server (`omxp::node`): configuration from a TOML file, admin
//! commands over its local admin API. See implementations/omxp-ref.md and
//! reference/demo/.

use omxp::node::{Config, admin_call, start};
use serde_json::{Value, json};

const USAGE: &str = "usage: omxp-server [-c CONFIG] [COMMAND]
  -c CONFIG               TOML configuration (default: $OMXP_CONFIG or
                          omxp-server.toml)
without COMMAND the server runs; commands call its admin API:
  send FROM TO TEXT [--subject S] [--ask] [--attach FILE]...
                          send a message (--ask: request a read receipt)
  reply USER N TEXT [--ask]
                          answer message N of USER's mailbox in its thread
  inbox USER              list USER's mailbox (numbered)
  read USER N             display message N (answers mutual read receipts)
  agree USER N            agree to the read-receipt request of message N
  end USER N              end mutual read receipts in message N's thread
  status USER ID          read status of USER's sent message ID
  policy                  the published policy and the signing key
  rotate                  add a new signing key (signs once logged)
  retire KID              retire an own key that no longer signs";

fn die(msg: &str) -> ! {
    eprintln!("{msg}\n\n{USAGE}");
    std::process::exit(2)
}

/// Builds the admin request of a command.
fn request(cmd: &str, args: &[String]) -> Result<(&'static str, String, Option<Value>), String> {
    let arg = |i: usize| {
        args.get(i)
            .cloned()
            .ok_or(format!("{cmd}: missing argument"))
    };
    let n = |i: usize| -> Result<usize, String> {
        arg(i)?.parse().map_err(|_| format!("{cmd}: not a number"))
    };
    let flag = |f: &str| args.iter().any(|a| a == f);
    let opts = |f: &str| -> Vec<String> {
        args.windows(2)
            .filter(|w| w[0] == f)
            .map(|w| w[1].clone())
            .collect()
    };
    Ok(match cmd {
        "send" | "reply" => {
            let mut attachments = vec![];
            for path in opts("--attach") {
                let data = std::fs::read(&path).map_err(|e| format!("{path}: {e}"))?;
                let name = std::path::Path::new(&path)
                    .file_name()
                    .map_or("file".into(), |n| n.to_string_lossy().into_owned());
                attachments.push(json!({
                    "name": name,
                    "type": "application/octet-stream",
                    "data": omxp::b64(&data),
                }));
            }
            let mut body = json!({
                "from": arg(0)?,
                "text": arg(2)?,
                "readReceipt": flag("--ask"),
                "attachments": attachments,
            });
            if cmd == "send" {
                body["to"] = json!([arg(1)?]);
            } else {
                body["replyTo"] = json!(n(1)?);
            }
            if let Some(s) = opts("--subject").pop() {
                body["subject"] = json!(s);
            }
            ("POST", "/send".into(), Some(body))
        }
        "inbox" => ("GET", format!("/mailbox/{}", arg(0)?), None),
        "read" | "agree" | "end" => (
            "POST",
            format!("/mailbox/{}/{}/{cmd}", arg(0)?, n(1)?),
            None,
        ),
        "status" => ("GET", format!("/sent/{}/{}", arg(0)?, arg(1)?), None),
        "policy" => ("GET", "/policy".into(), None),
        "rotate" => ("POST", "/keys/rotate".into(), None),
        "retire" => (
            "POST",
            "/keys/retire".into(),
            Some(json!({ "kid": arg(0)? })),
        ),
        _ => return Err(format!("unknown command {cmd}")),
    })
}

#[tokio::main]
async fn main() {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    let mut path = std::env::var("OMXP_CONFIG").unwrap_or("omxp-server.toml".into());
    if args.first().is_some_and(|a| a == "-c") {
        if args.len() < 2 {
            die("-c needs a value");
        }
        path = args.remove(1);
        args.remove(0);
    }
    if args.first().is_some_and(|a| a == "-h" || a == "--help") {
        println!("{USAGE}");
        return;
    }
    let cfg = Config::load(path.as_ref()).unwrap_or_else(|e| die(&e.to_string()));
    if let Some(cmd) = args.first() {
        let (method, url, body) = request(cmd, &args[1..]).unwrap_or_else(|e| die(&e));
        match admin_call(&cfg, method, &url, body).await {
            Ok(v) => println!("{}", serde_json::to_string_pretty(&v).unwrap()),
            Err(e) => {
                eprintln!("error: {e}");
                std::process::exit(1)
            }
        }
        return;
    }
    let running = start(&cfg).await.unwrap_or_else(|e| die(&e.to_string()));
    println!(
        "{} serving {} on {}, admin API on {}, signing with {}",
        cfg.domain,
        cfg.endpoint(),
        running.listen,
        running.admin_listen,
        running.server.hop_key().kid
    );
    // Runs until killed (SIGTERM/SIGINT end the process).
    std::future::pending::<()>().await;
}
