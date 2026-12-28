//! Local OMXP demo: two transparency logs and two domain servers
//! (a.example, b.example) over HTTPS on 127.0.0.1, in one process, with the
//! in-memory DNS and test CA of `omxp::testing`. Reads commands from stdin
//! (`help` lists them). LOCAL DEMO ONLY: deterministic insecure keys, no
//! real DNS, nothing reachable from outside. See implementations/omxp-ref.md.

use omxp::log::Logger;
use omxp::model::{ForwardKind, Forwarded, Message, ReadReceipt};
use omxp::server::Stored;
use omxp::testing::{Net, Node, message};
use omxp::transparency::LogList;
use std::io::{BufRead, Write};

const HELP: &str = "commands (users: alice bob carol dave erin @ a.example or b.example):
  send FROM TO TEXT        send a message
  ask FROM TO TEXT         send it with a read-receipt request
  inbox USER               list USER's messages (numbered)
  agree USER N             agree to the read-receipt request of message N
  read USER N              display message N (answers mutual read receipts)
  reply USER N TEXT        answer message N in its thread
  forward USER N TO        forward message N wrapped (verified per layer)
  readby USER ID           who has read USER's sent message ID
  help | quit";

fn thread() -> String {
    format!("t_{}", omxp::hex(&omxp::random_bytes::<12>()))
}

fn new_message(from: &str, to: &str, text: &str) -> Message {
    let mut m = message(from, to, omxp::now());
    m.from.name = None;
    m.subject = Some(text.chars().take(40).collect());
    m.body[0].content = Some(text.into());
    m.thread = thread();
    m
}

struct Demo {
    nodes: Vec<Node>,
}

impl Demo {
    fn node(&self, user: &str) -> Result<&Node, String> {
        let d = user.rsplit_once('@').map(|x| x.1).unwrap_or("");
        self.nodes
            .iter()
            .find(|n| n.domain == d)
            .ok_or(format!("no server for {user:?}"))
    }

    fn stored(&self, user: &str, n: &str) -> Result<Stored, String> {
        let i: usize = n.parse().map_err(|_| format!("not a number: {n}"))?;
        self.node(user)?
            .server
            .mailbox(user)
            .get(i.wrapping_sub(1))
            .cloned()
            .ok_or(format!("{user} has no message {i}"))
    }

    async fn send(&self, m: Message, blobs: &[Vec<u8>]) -> Result<String, String> {
        let (id, d) = self
            .node(&m.from.address)?
            .server
            .send_with_blobs(m, blobs)
            .await
            .map_err(|e| e.to_string())?;
        let mut out = format!("sent {id}");
        for r in d.iter().flat_map(|d| &d.receipts) {
            out += &format!(
                "\n  receipt: {:?} for {} signed by {}",
                r.status, r.rcpt, r.by
            );
        }
        Ok(out)
    }

    async fn run(&self, line: &str) -> Result<String, String> {
        let mut w = line.splitn(4, ' ');
        let (cmd, a1, a2, rest) = (
            w.next().unwrap_or(""),
            w.next().unwrap_or(""),
            w.next().unwrap_or(""),
            w.next().unwrap_or(""),
        );
        let t = omxp::now();
        match cmd {
            "" => Ok(String::new()),
            "help" => Ok(HELP.into()),
            "send" | "ask" => {
                let mut m = new_message(a1, a2, rest);
                if cmd == "ask" {
                    m.read_receipt = Some(ReadReceipt::Requested);
                }
                self.send(m, &[]).await
            }
            "inbox" => {
                let mut out = String::new();
                for (i, s) in self.node(a1)?.server.mailbox(a1).iter().enumerate() {
                    let m = Message::parse(&s.bytes).map_err(|e| e.to_string())?;
                    let text = m.body.first().and_then(|b| b.content.clone());
                    out += &format!(
                        "{}. from {} via {}, {}: {:?}\n   id {}, log-confirmed {}",
                        i + 1,
                        m.from.address,
                        s.delivering,
                        if m.read_receipt.is_some() {
                            "read receipt requested"
                        } else {
                            "no request"
                        },
                        text.unwrap_or_default(),
                        s.id,
                        s.log_confirmed,
                    );
                    for l in &s.layers {
                        out += &format!(
                            "\n   wrapped layer from {}: {:?}, log-confirmed {}",
                            l.from.as_deref().unwrap_or("?"),
                            l.result,
                            l.log_confirmed
                        );
                    }
                    out += "\n";
                }
                Ok(if out.is_empty() {
                    "empty".into()
                } else {
                    out.trim_end().into()
                })
            }
            "agree" | "read" => {
                let s = self.stored(a1, a2)?;
                let server = &self.node(a1)?.server;
                let r = if cmd == "agree" {
                    Some(server.agree_read_receipt(&s.id, a1, t).await)
                } else {
                    server.display(&s.id, a1, t).await.transpose()
                };
                match r {
                    Some(Ok(r)) => Ok(format!("sent {:?} to the author", r.status)),
                    Some(Err(e)) => Err(e.to_string()),
                    None => Ok("displayed, nothing owed".into()),
                }
            }
            "reply" => {
                let s = self.stored(a1, a2)?;
                let orig = Message::parse(&s.bytes).map_err(|e| e.to_string())?;
                let mut m = new_message(a1, &orig.from.address, rest);
                m.thread = orig.thread;
                m.in_reply_to = Some(vec![s.id]);
                self.send(m, &[]).await
            }
            "forward" => {
                let s = self.stored(a1, a2)?;
                let orig = Message::parse(&s.bytes).map_err(|e| e.to_string())?;
                let mut chain = orig.forwarded.map(|f| f.chain).unwrap_or_default();
                // Deeper layers travel along as blobs (01 §5.5.1).
                let mut blobs = vec![];
                for id in &chain {
                    let b = self
                        .node(a1)?
                        .server
                        .blob(id)
                        .ok_or("deeper layer missing")?;
                    blobs.push(b.to_vec());
                }
                chain.push(s.id.clone());
                blobs.push(s.bytes.clone());
                let mut m = new_message(a1, rest, "Forwarded message");
                m.forwarded = Some(Forwarded {
                    kind: ForwardKind::Omxp,
                    original: s.id,
                    signature: Some(s.signature),
                    smtp_auth: None,
                    chain,
                    evidence: None,
                });
                self.send(m, &blobs).await
            }
            "readby" => {
                let v = self.node(a1)?.server.read_by(a1, a2);
                Ok(if v.is_empty() {
                    "nobody yet".into()
                } else {
                    v.iter()
                        .map(|(who, at)| format!("{who} at {}", omxp::format_time(*at)))
                        .collect::<Vec<_>>()
                        .join("\n")
                })
            }
            _ => Err(format!("unknown command {cmd:?}, try help")),
        }
    }
}

#[tokio::main]
async fn main() {
    let net = Net::new();
    let dir = std::env::temp_dir().join(format!("omxp-demo-{}", std::process::id()));
    let logs = [
        net.log("log1.example", &dir.join("log1")).await,
        net.log("log2.example", &dir.join("log2")).await,
    ];
    let list = LogList {
        updated: None,
        logs: vec![logs[0].info("Log One"), logs[1].info("Log Two")],
    };
    let nodes = vec![net.node("a.example").await, net.node("b.example").await];
    let loggers: Vec<_> = nodes
        .iter()
        .map(|n| Logger::new(list.clone(), vec![n.key.clone()]))
        .collect();
    let t = omxp::now();
    for (n, l) in nodes.iter().zip(&loggers) {
        l.run(&n.server, t).await.expect("submit key set");
    }
    for l in &logs {
        l.server.log.publish(t).expect("tree head");
    }
    for (n, l) in nodes.iter().zip(&loggers) {
        l.run(&n.server, t).await.expect("proofs");
        n.server.discovery.set_logs(list.clone());
        n.server
            .spawn_status_task(std::time::Duration::from_secs(5));
        println!(
            "{} at https://127.0.0.1:{}/omxp/v1, key set logged in {} logs",
            n.domain,
            n.port,
            n.server.policy().transparency.len()
        );
    }
    println!("{HELP}");
    let demo = Demo { nodes };
    let stdin = std::io::stdin();
    loop {
        print!("> ");
        let _ = std::io::stdout().flush();
        let mut line = String::new();
        if stdin.lock().read_line(&mut line).unwrap_or(0) == 0 {
            break;
        }
        let line = line.trim();
        if line == "quit" {
            break;
        }
        match demo.run(line).await {
            Ok(s) if s.is_empty() => {}
            Ok(s) => println!("{s}"),
            Err(e) => println!("error: {e}"),
        }
    }
    let _ = std::fs::remove_dir_all(dir);
}
