//! Discovery (01 §2): the `_omxp` SVCB record only announces OMXP; the signed
//! policy is fetched from `https://omxp.<domain>/.well-known/omxp` with the
//! hardening of 01 §2.5. One policy cache with pinning, key continuity and
//! stage handling (01 §2.3, §2.4, §3.4, 06 §8) serves both directions.

use crate::dane::Tlsa;
use crate::keys::continuity;
use crate::model::{Policy, Stage};
use crate::transparency::{
    Fork, LogList, LogState, TreeHead, Witness, check_consistency, check_policy, decode_hash,
    log_id, verify_tree_head,
};
use crate::{Code, Error, MAX_POLICY_SIZE, Result};
use std::collections::HashMap;
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// One SVCB record of `_omxp.<domain>` (01 §2.1). Informative only.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Svcb {
    /// 0 = AliasMode.
    pub priority: u16,
    pub target: String,
    pub port: Option<u16>,
}

/// One DNS answer with its DNSSEC status (RFC 4035 §4.3). `T` is the
/// record type: [`Svcb`], a CNAME target (`String`) or [`Tlsa`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DnsAnswer<T = Svcb> {
    /// Records, empty for NODATA/NXDOMAIN. `secure`: validated as Secure;
    /// otherwise provably Insecure (unsigned zone).
    Records { records: Vec<T>, secure: bool },
    /// Signed zone, validation failed: never fall back to SMTP (01 §2.3).
    Bogus,
    /// No status could be determined, also SERVFAIL and timeouts, which
    /// 12 §2 rule 3 treats alike.
    Indeterminate,
}

impl<T> DnsAnswer<T> {
    /// Records from an unsigned zone.
    pub fn insecure(records: Vec<T>) -> Self {
        DnsAnswer::Records {
            records,
            secure: false,
        }
    }
    /// DNSSEC-validated records.
    pub fn secure(records: Vec<T>) -> Self {
        DnsAnswer::Records {
            records,
            secure: true,
        }
    }
}

/// DNS access. A production resolver must validate DNSSEC and report the
/// status of every answer (01 §2.2, 12 §2): `crate::dns::DnsResolver`
/// (feature `dns`) for the real network, [`FakeDns`] in tests.
pub trait Resolver: Send + Sync {
    fn svcb<'a>(&'a self, owner: &'a str) -> BoxFuture<'a, DnsAnswer>;
    /// Addresses of `host`. Port 0 means "the port of the URL"; a non-zero
    /// port overrides it (used only by the test harness).
    fn addrs<'a>(&'a self, host: &'a str) -> BoxFuture<'a, Vec<SocketAddr>>;
    /// The chain of `host` (12 §2): its CNAME targets in order (empty if
    /// none), with one status for all answers of the chain including the
    /// final A/AAAA: bogus/indeterminate if any answer is, otherwise
    /// insecure if any answer is insecure, secure only if all are. The
    /// default is an unsigned zone without CNAMEs.
    fn chain<'a>(&'a self, _host: &'a str) -> BoxFuture<'a, DnsAnswer<String>> {
        Box::pin(async { DnsAnswer::insecure(vec![]) })
    }
    /// TLSA records at `name`. The default is an unsigned zone without any.
    fn tlsa<'a>(&'a self, _name: &'a str) -> BoxFuture<'a, DnsAnswer<Tlsa>> {
        Box::pin(async { DnsAnswer::insecure(vec![]) })
    }
}

/// In-memory DNS for tests. Unknown names answer NODATA from an unsigned zone.
#[derive(Default)]
pub struct FakeDns {
    svcb: Mutex<HashMap<String, DnsAnswer>>,
    hosts: Mutex<HashMap<String, Vec<SocketAddr>>>,
    chains: Mutex<HashMap<String, DnsAnswer<String>>>,
    tlsa: Mutex<HashMap<String, DnsAnswer<Tlsa>>>,
}

impl FakeDns {
    pub fn set_svcb(&self, owner: &str, answer: DnsAnswer) {
        self.svcb.lock().unwrap().insert(owner.into(), answer);
    }
    pub fn set_host(&self, host: &str, addrs: Vec<SocketAddr>) {
        self.hosts.lock().unwrap().insert(host.into(), addrs);
    }
    pub fn set_chain(&self, host: &str, answer: DnsAnswer<String>) {
        self.chains.lock().unwrap().insert(host.into(), answer);
    }
    pub fn set_tlsa(&self, name: &str, answer: DnsAnswer<Tlsa>) {
        self.tlsa.lock().unwrap().insert(name.into(), answer);
    }
}

fn lookup<T: Clone>(m: &Mutex<HashMap<String, DnsAnswer<T>>>, k: &str) -> DnsAnswer<T> {
    let a = m.lock().unwrap().get(k).cloned();
    a.unwrap_or(DnsAnswer::insecure(vec![]))
}

impl Resolver for FakeDns {
    fn svcb<'a>(&'a self, owner: &'a str) -> BoxFuture<'a, DnsAnswer> {
        let a = lookup(&self.svcb, owner);
        Box::pin(async move { a })
    }
    fn addrs<'a>(&'a self, host: &'a str) -> BoxFuture<'a, Vec<SocketAddr>> {
        let a = self
            .hosts
            .lock()
            .unwrap()
            .get(host)
            .cloned()
            .unwrap_or_default();
        Box::pin(async move { a })
    }
    fn chain<'a>(&'a self, host: &'a str) -> BoxFuture<'a, DnsAnswer<String>> {
        let a = lookup(&self.chains, host);
        Box::pin(async move { a })
    }
    fn tlsa<'a>(&'a self, name: &'a str) -> BoxFuture<'a, DnsAnswer<Tlsa>> {
        let a = lookup(&self.tlsa, name);
        Box::pin(async move { a })
    }
}

/// Globally routable unicast (01 §2.5). Rejects loopback, private, link-local,
/// unique-local, CGNAT, multicast, unspecified, benchmarking, documentation and
/// other special-purpose ranges that are not globally reachable.
pub fn is_global(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, c, _] = v4.octets();
            !(a == 0
                || a == 10
                || a == 127
                || a >= 224
                || (a == 100 && (64..128).contains(&b))
                || (a == 169 && b == 254)
                || (a == 172 && (16..32).contains(&b))
                || (a == 192 && b == 168)
                || (a == 192 && b == 0 && (c == 0 || c == 2))
                || (a == 198 && (b == 18 || b == 19))
                || (a == 198 && b == 51 && c == 100)
                || (a == 203 && b == 0 && c == 113))
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_global(IpAddr::V4(v4));
            }
            let s = v6.segments();
            !(v6.is_unspecified()
                || v6.is_loopback()
                || (s[0] & 0xfe00) == 0xfc00 // unique local
                || (s[0] & 0xffc0) == 0xfe80 // link local
                || (s[0] & 0xff00) == 0xff00 // multicast
                || (s[0] == 0x2001 && s[1] == 0x0db8) // documentation
                || (s[0] == 0x2001 && s[1] < 0x0200) // IETF protocol assignments
                || (s[0] == 0x0100 && s[1] == 0 && s[2] == 0 && s[3] == 0) // discard
                || (s[0] == 0x0064 && s[1] == 0xff9b)) // NAT64
        }
    }
}

/// reqwest resolver that applies the address check after resolution, on the
/// addresses actually used for the connection (no re-resolution).
struct Guarded {
    inner: Arc<dyn Resolver>,
    allow: Vec<IpAddr>,
}

impl reqwest::dns::Resolve for Guarded {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let (inner, allow, host) = (
            self.inner.clone(),
            self.allow.clone(),
            name.as_str().to_string(),
        );
        Box::pin(async move {
            let ok: Vec<SocketAddr> = inner
                .addrs(&host)
                .await
                .into_iter()
                .filter(|a| is_global(a.ip()) || allow.contains(&a.ip()))
                .collect();
            if ok.is_empty() {
                return Err(Box::new(Error::new(
                    Code::Ssrf,
                    format!("{host}: no allowed address"),
                )) as _);
            }
            Ok(Box::new(ok.into_iter()) as reqwest::dns::Addrs)
        })
    }
}

/// Settings for the HTTP side of discovery and delivery.
#[derive(Default, Clone)]
pub struct HttpConfig {
    /// Extra trust anchors (DER). When set, the built-in web PKI roots are
    /// disabled: this is for test CAs only.
    pub test_roots: Vec<Vec<u8>>,
    /// Administrator allowlist of non-global addresses (01 §2.5).
    pub allow_ips: Vec<IpAddr>,
}

fn builder(resolver: Arc<dyn Resolver>, cfg: &HttpConfig) -> reqwest::ClientBuilder {
    reqwest::Client::builder()
        .https_only(true)
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(10))
        .dns_resolver(Arc::new(Guarded {
            inner: resolver,
            allow: cfg.allow_ips.clone(),
        }))
}

/// HTTPS client that authenticates the server only by `tlsa` (12 §2 rule 1).
pub fn dane_client(
    resolver: Arc<dyn Resolver>,
    cfg: &HttpConfig,
    tlsa: Vec<Tlsa>,
) -> reqwest::Client {
    builder(resolver, cfg)
        .use_preconfigured_tls(crate::dane::client_config(tlsa))
        .build()
        .expect("client")
}

/// HTTPS client: TLS 1.3, no redirects, 10 s timeout, guarded resolver.
pub fn http_client(resolver: Arc<dyn Resolver>, cfg: &HttpConfig) -> reqwest::Client {
    let mut b = builder(resolver, cfg)
        .use_rustls_tls()
        .min_tls_version(reqwest::tls::Version::TLS_1_3);
    if !cfg.test_roots.is_empty() {
        b = b.tls_built_in_root_certs(false);
        for der in &cfg.test_roots {
            b = b.add_root_certificate(reqwest::Certificate::from_der(der).expect("valid DER"));
        }
    }
    b.build().expect("client")
}

/// A cached policy.
#[derive(Debug, Clone)]
pub struct Cached {
    pub policy: Arc<Policy>,
    pub fetched: i64,
    /// Passed the transparency check, or mode `off` or `audit`. `false` is
    /// "not log-confirmed" (12 §5): shown as a warning, pinned for at most
    /// [`UNCONFIRMED_PIN`].
    pub log_confirmed: bool,
    /// Accepted in mode `audit` or `enforce` with a passing check: while this
    /// pin holds, later policies must pass too (12 §5 no downgrade,
    /// 01 §3.4 rule 4).
    pub passed: bool,
}

/// Transparency mode of a verifier (12 §10).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Off,
    Audit,
    Enforce,
}

/// Longest pin of a policy that is not log-confirmed, whatever its `maxAge`
/// (12 §5).
pub const UNCONFIRMED_PIN: i64 = 86_400;

impl Cached {
    pub fn expires(&self) -> i64 {
        let max_age = self.policy.max_age as i64;
        self.fetched
            + if self.log_confirmed {
                max_age
            } else {
                max_age.min(UNCONFIRMED_PIN)
            }
    }
    /// Pinned: stage ≥ `coexist` and not expired (01 §2.3).
    pub fn pinned(&self, now: i64) -> bool {
        self.policy.pins() && now < self.expires()
    }
}

/// Outbound routing decision for a recipient domain.
#[derive(Debug, Clone)]
pub enum Route {
    Omxp(Arc<Policy>),
    Smtp,
    /// Temporary failure; do not use SMTP now.
    Retry(Error),
}

/// After an OMXP delivery failure: SMTP fallback only at stage `testing` (01 §4.7).
pub fn may_fallback_to_smtp(p: &Policy) -> bool {
    p.stage == Stage::Testing
}

/// A DANE client with the TLSA set it was built for.
type DaneClient = (Vec<Tlsa>, reqwest::Client);

/// Discovery with one policy cache for inbound verification and outbound
/// routing (01 §2.3 point 3: learning from inbound).
pub struct Discovery {
    resolver: Arc<dyn Resolver>,
    cfg: HttpConfig,
    http: reqwest::Client,
    cache: Mutex<HashMap<String, Cached>>,
    /// Failed fetches: domain → (retry not before, current backoff seconds,
    /// code of the failure).
    negative: Mutex<HashMap<String, (i64, i64, Code)>>,
    /// Mode and local log list (12 §6, §10).
    logs: Mutex<(Mode, Arc<LogList>)>,
    /// Tree heads seen per log (12 §7).
    witness: Mutex<Witness>,
    /// DANE clients by host and port, rebuilt when the TLSA set changes, so
    /// the requests of one delivery share a connection pool.
    /// shortcut: never evicted; one entry per DANE host talked to, bound it
    /// if a relay talks to very many.
    dane_clients: Mutex<HashMap<(String, u16), DaneClient>>,
    /// Last accepted pin override per domain (12 §5.1 rule 6).
    overrides: Mutex<HashMap<String, i64>>,
}

impl Discovery {
    pub fn new(resolver: Arc<dyn Resolver>, cfg: &HttpConfig) -> Discovery {
        Discovery {
            http: http_client(resolver.clone(), cfg),
            cfg: cfg.clone(),
            resolver,
            cache: Mutex::default(),
            negative: Mutex::default(),
            logs: Mutex::new((Mode::Off, Arc::default())),
            overrides: Mutex::default(),
            witness: Mutex::default(),
            dane_clients: Mutex::default(),
        }
    }

    /// Configures the local log list (12 §6) and mode `enforce` (12 §10).
    pub fn set_logs(&self, list: LogList) {
        self.set_mode(Mode::Enforce, list);
    }

    /// Sets the transparency mode and log list (12 §10). Switching to `off`
    /// drops the pins taken with a passing check, so the next fetch is a
    /// first contact (12 §5 no downgrade); the other modes keep them.
    pub fn set_mode(&self, mode: Mode, list: LogList) {
        *self.logs.lock().unwrap() = (mode, Arc::new(list));
        if mode == Mode::Off {
            self.cache.lock().unwrap().retain(|_, c| !c.passed);
        }
    }

    /// The log list in use; logs found forked are `retired` in it.
    pub fn log_list(&self) -> Arc<LogList> {
        self.logs.lock().unwrap().1.clone()
    }

    pub fn mode(&self) -> Mode {
        self.logs.lock().unwrap().0
    }

    /// Records a tree head seen in a policy, from a log or from a peer
    /// (12 §7). Heads of unlisted or retired logs and heads that do not
    /// verify are ignored. A fork stops counting the log at once.
    pub fn observe_head(&self, th: &TreeHead, now: i64) -> Option<Fork> {
        let list = self.logs.lock().unwrap().1.clone();
        verify_tree_head(th, &list, now).ok().flatten()?;
        let fork = self.witness.lock().unwrap().observe(th);
        if fork.is_some() {
            self.stop_counting(&th.log);
        }
        fork
    }

    /// The largest tree head per log (12 §7, `log-gossip`).
    pub fn tree_heads(&self) -> Vec<TreeHead> {
        self.witness.lock().unwrap().largest()
    }

    /// Fork evidence found so far (12 §7: publish it to log list maintainers).
    pub fn forks(&self) -> Vec<Fork> {
        self.witness.lock().unwrap().forks().to_vec()
    }

    /// Fetches consistency proofs from the logs for every pair of seen tree
    /// heads not checked yet (12 §7); call it batched, not per policy. A
    /// proof that fails is a fork and the log stops counting; a log that
    /// does not answer stays "consistency unchecked" and is retried.
    /// shortcut: no alert when a log stays silent beyond its merge delay,
    /// and cached policies that relied on a forked log are not re-checked.
    pub async fn check_logs(&self, now: i64) -> Vec<Fork> {
        let list = self.logs.lock().unwrap().1.clone();
        let pending = self.witness.lock().unwrap().unchecked();
        let mut forks = vec![];
        for (old, new) in pending {
            // A retired log's heads prove nothing any more (12 §6): drop them.
            let Some(log) = list.find(&old.log).filter(|l| l.state != LogState::Retired) else {
                self.witness.lock().unwrap().checked(&old);
                continue;
            };
            let url = format!(
                "{}/consistency?first={}&second={}",
                log.url, old.tree_size, new.tree_size
            );
            let Ok(http) = self.http_for(&url).await else {
                continue;
            };
            let Ok(body) = get_limited(&http, &url, MAX_POLICY_SIZE).await else {
                continue;
            };
            let Ok(path) = crate::ijson::parse::<ConsistencyBody>(&body, MAX_POLICY_SIZE) else {
                continue;
            };
            // A malformed answer is no answer; only a proof that fails is a fork.
            if !path.path.iter().all(|h| decode_hash(h).is_ok()) {
                continue;
            }
            let mut w = self.witness.lock().unwrap();
            match check_consistency(&old, &new, &path.path, &list, now) {
                Ok(()) => w.checked(&old),
                Err(_) => {
                    w.fork(old.clone(), new.clone());
                    forks.push((old, new));
                }
            }
        }
        for (a, _) in &forks {
            self.stop_counting(&a.log);
        }
        forks
    }

    /// A forked log no longer counts (12 §7): it becomes `retired` in the
    /// local list.
    fn stop_counting(&self, id: &str) {
        let mut g = self.logs.lock().unwrap();
        let mut list = (*g.1).clone();
        for l in list.logs.iter_mut().filter(|l| log_id(&l.key) == id) {
            l.state = LogState::Retired;
        }
        g.1 = Arc::new(list);
    }

    pub fn http(&self) -> &reqwest::Client {
        &self.http
    }

    pub fn cached(&self, domain: &str) -> Option<Cached> {
        self.cache.lock().unwrap().get(domain).cloned()
    }

    /// Seeds or replaces a cache entry (tests, learning from inbound).
    pub fn insert(&self, policy: Policy, fetched: i64) {
        let c = Cached {
            policy: Arc::new(policy),
            fetched,
            log_confirmed: true,
            passed: false,
        };
        self.cache
            .lock()
            .unwrap()
            .insert(c.policy.domain.clone(), c);
    }

    /// Best SVCB target of `_omxp.<domain>`. AliasMode is followed up to 4
    /// times and wins over ServiceMode records in the same set (RFC 9460
    /// §2.4.1); an alias to "." means no service (RFC 9460 §2.5.1). Only the
    /// presence counts: nothing is taken from the target (01 §2.1), so there
    /// is no failover between records.
    pub async fn target(&self, domain: &str) -> Result<Option<Svcb>> {
        let mut owner = format!("_omxp.{domain}");
        for _ in 0..4 {
            match self.resolver.svcb(&owner).await {
                DnsAnswer::Bogus => return Err(bogus(&owner)),
                DnsAnswer::Indeterminate => {
                    return Err(Error::new(Code::PolicyFetch, format!("{owner}: DNS error")));
                }
                DnsAnswer::Records { records: rs, .. } => {
                    match rs.iter().find(|r| r.priority == 0) {
                        Some(alias) if alias.target == "." => return Ok(None),
                        Some(alias) => owner = alias.target.clone(),
                        None => return Ok(rs.iter().min_by_key(|r| r.priority).cloned()),
                    }
                }
            }
        }
        Err(Error::new(
            Code::PolicyFetch,
            format!("_omxp.{domain}: alias chain too long"),
        ))
    }

    /// Fetches and validates the policy of `domain` (01 §2.2, §2.5) and runs
    /// the transparency check (12 §5) when a log list is set. A policy that
    /// fails the check is still returned, with the failure: it is "not
    /// log-confirmed", never a reason to use SMTP.
    pub async fn fetch(&self, domain: &str, now: i64) -> Result<(Policy, Option<Error>)> {
        if let Some((until, _, code)) = self.negative.lock().unwrap().get(domain)
            && now < *until
        {
            return Err(Error::new(*code, format!("{domain}: negative-cached")));
        }
        let mode = self.mode();
        let res = match self.fetch_uncached(domain).await {
            Ok((p, dane)) => match (mode != Mode::Off)
                .then(|| {
                    // Heads first, so a fork they reveal stops counting that log.
                    for proof in &p.transparency {
                        self.observe_head(&proof.tree_head, now);
                    }
                    let logs = self.logs.lock().unwrap().1.clone();
                    check_policy(&p, &logs, now).err()
                })
                .flatten()
            {
                // DNSSEC exception (12 §5): with `_omxp` validated and no DANE,
                // missing proofs are a failed fetch, not "not log-confirmed".
                Some(e) if !dane && mode == Mode::Enforce => {
                    match self.resolver.svcb(&format!("_omxp.{domain}")).await {
                        DnsAnswer::Records { secure: false, .. } => Ok((p, Some(e))),
                        DnsAnswer::Records { secure: true, .. } => Err(e),
                        _ => Err(bogus(&format!("_omxp.{domain}"))),
                    }
                }
                check => Ok((p, check)),
            },
            Err(e) => Err(e),
        };
        if let Err(e) = &res {
            self.back_off(domain, now, e.code);
        }
        res
    }

    /// Negative cache, 5 minutes doubling up to 1 hour (01 §2.5), so
    /// requests naming a failing domain do not cause a fetch each.
    fn back_off(&self, domain: &str, now: i64, code: Code) {
        if code == Code::NoOmxp {
            return;
        }
        let mut neg = self.negative.lock().unwrap();
        let backoff = neg.get(domain).map_or(300, |(_, b, _)| (b * 2).min(3600));
        neg.insert(domain.into(), (now + backoff, backoff, code));
    }

    /// The policy URL is fixed (01 §2.2); the SVCB answer is not used for it.
    /// Returns the policy and whether DANE authenticated the fetch (12 §2).
    async fn fetch_uncached(&self, domain: &str) -> Result<(Policy, bool)> {
        let host = format!("omxp.{domain}");
        let url = format!("https://{host}/.well-known/omxp");
        let (http, dane) = self.client_for(&host, 443).await?;
        let body = get_limited(&http, &url, MAX_POLICY_SIZE).await?;
        Ok((Policy::parse(&body, domain)?, dane))
    }

    /// HTTPS client for `host:port` with DANE where it applies (12 §2), and
    /// whether it does.
    async fn client_for(&self, host: &str, port: u16) -> Result<(reqwest::Client, bool)> {
        Ok(match self.dane(host, port).await? {
            Some(t) => {
                let mut m = self.dane_clients.lock().unwrap();
                let key = (host.to_string(), port);
                let c = match m.get(&key) {
                    Some((old, c)) if *old == t => c.clone(),
                    _ => {
                        let c = dane_client(self.resolver.clone(), &self.cfg, t.clone());
                        m.insert(key, (t, c.clone()));
                        c
                    }
                };
                (c, true)
            }
            None => (self.http.clone(), false),
        })
    }

    /// HTTPS client for a URL under a policy's `endpoint`: DANE for the
    /// endpoint host too (12 §2 SHOULD).
    pub async fn http_for(&self, url: &str) -> Result<reqwest::Client> {
        let u = reqwest::Url::parse(url)
            .map_err(|e| Error::new(Code::PolicyFetch, format!("{url}: {e}")))?;
        match (u.host_str(), u.port_or_known_default()) {
            (Some(h), Some(p)) => Ok(self.client_for(h, p).await?.0),
            _ => Err(Error::new(Code::PolicyFetch, format!("{url}: no host"))),
        }
    }

    /// DANE for `host:port` (12 §2): usable TLSA records of a secure chain
    /// (rule 1), `None` for WebPKI only (rules 2 and 4), an error when an
    /// answer is bogus or indeterminate (rule 3). TLSA is looked up at the
    /// CNAME target first, then at `host` (RFC 7671 §7).
    async fn dane(&self, host: &str, port: u16) -> Result<Option<Vec<Tlsa>>> {
        let target = match self.resolver.chain(host).await {
            DnsAnswer::Records { secure: false, .. } => return Ok(None),
            DnsAnswer::Records { records, .. } => records.last().cloned(),
            _ => return Err(bogus(host)),
        };
        for name in target.iter().map(String::as_str).chain([host]) {
            let name = format!("_{port}._tcp.{name}");
            match self.resolver.tlsa(&name).await {
                DnsAnswer::Records {
                    records,
                    secure: true,
                } if records.iter().any(Tlsa::usable) => return Ok(Some(records)),
                DnsAnswer::Records { .. } => {}
                _ => return Err(bogus(&name)),
            }
        }
        Ok(None)
    }

    /// Fetches, checks key continuity against an unexpired cached policy and
    /// stores the result. On a continuity failure the cached policy stays
    /// (all fields, stage included) and the error is `key-change`. An accepted
    /// `none` policy replaces any pin (01 §2.4) but stays usable for
    /// verifying the domain's own mail. A policy that fails the transparency
    /// check is accepted as not log-confirmed (12 §5), except over an
    /// unexpired pin taken with a passing check: no downgrade (01 §3.4
    /// rule 4). In mode `audit` a failing policy is accepted with its normal
    /// pin; the failure is only recorded (`passed: false`).
    /// shortcut: audit failures are not reported (01 §7).
    pub async fn refresh(&self, domain: &str, now: i64) -> Result<Cached> {
        let (fresh, check) = self.fetch(domain, now).await?;
        let mode = self.mode();
        if let Some(old) = self.cached(domain).filter(|o| now < o.expires()) {
            if let Some(e) = check.as_ref().filter(|_| old.passed) {
                self.back_off(domain, now, e.code);
                return Err(e.clone());
            }
            if *old.policy != fresh
                && let Err(e) = continuity(&old.policy, &fresh)
            {
                // 12 §5.1: only an override lifts a pin taken with proofs.
                if !(old.passed
                    && check.is_none()
                    && self.pin_override(&old.policy, &fresh, now).await)
                {
                    return Err(e);
                }
            }
        }
        let mut cache = self.cache.lock().unwrap();
        let c = Cached {
            policy: Arc::new(fresh),
            fetched: now,
            log_confirmed: check.is_none() || mode == Mode::Audit,
            passed: check.is_none() && mode != Mode::Off,
        };
        cache.insert(domain.into(), c.clone());
        drop(cache);
        self.negative.lock().unwrap().remove(domain);
        Ok(c)
    }

    /// Whether `fresh` carries a pin override that lifts the pin `old`
    /// (12 §5.1 rules 1 to 6).
    // shortcut: rule 3b (DANE) is not offered; stored objects that verified
    // only with the target's keys are not marked `planted-key`.
    async fn pin_override(&self, old: &Policy, fresh: &Policy, now: i64) -> bool {
        if self
            .overrides
            .lock()
            .unwrap()
            .get(&fresh.domain)
            .is_some_and(|t| now < t + 86_400)
        {
            return false;
        }
        let list = self.log_list();
        for ov in fresh.pin_overrides.iter().flatten() {
            let mut pred = HashMap::new();
            for p in &old.transparency {
                let Ok(Some(log)) = crate::transparency::verify_tree_head(&p.tree_head, &list, now)
                else {
                    continue;
                };
                if let Ok(Some(i)) =
                    crate::log::predecessor(self, log, &fresh.domain, p.leaf_index).await
                {
                    pred.insert((log.url.clone(), p.leaf_index), i);
                }
            }
            let lookup =
                |l: &crate::transparency::LogInfo, i: u64| pred.get(&(l.url.clone(), i)).copied();
            if crate::transparency::check_override(old, fresh, ov, false, &lookup, &list, now)
                .is_ok()
            {
                self.overrides
                    .lock()
                    .unwrap()
                    .insert(fresh.domain.clone(), now);
                return true;
            }
        }
        false
    }

    /// Policy for verifying `domain`'s signatures: the cached one if unexpired
    /// and it knows `kid`, otherwise a refresh.
    pub async fn policy_for(
        &self,
        domain: &str,
        kid: Option<&str>,
        now: i64,
    ) -> Result<Arc<Policy>> {
        self.policy_entry(domain, kid, now).await.map(|c| c.policy)
    }

    /// As [`Self::policy_for`], with `log_confirmed` from the same cache
    /// entry, so a concurrent refresh cannot pair old keys with a new flag.
    pub async fn policy_entry(&self, domain: &str, kid: Option<&str>, now: i64) -> Result<Cached> {
        if let Some(c) = self.cached(domain)
            && now < c.expires()
            && kid.is_none_or(|k| has_kid(&c.policy, k))
        {
            return Ok(c);
        }
        self.refresh(domain, now).await
    }

    /// Outbound routing for a recipient domain (01 §2.3, §2.4, 06 §8.1).
    pub async fn route(&self, domain: &str, now: i64) -> Route {
        let cached = self.cached(domain);
        let pin = cached.clone().filter(|c| c.pinned(now));
        let as_route = |p: Arc<Policy>| {
            if p.stage == Stage::None {
                Route::Smtp
            } else {
                Route::Omxp(p)
            }
        };
        match self.target(domain).await {
            Err(e) => Route::Retry(e),
            // Record gone (or never there): a pin wins over DNS (downgrade blocked).
            Ok(None) => pin.map_or(Route::Smtp, |c| Route::Omxp(c.policy)),
            Ok(Some(_)) => {
                // Refresh after half of maxAge, so a pin never silently lapses,
                // and at least daily, so revocations arrive (01 §2.3).
                let fresh_for = |c: &Cached| ((c.expires() - c.fetched) / 2).min(86_400);
                if let Some(c) = cached.filter(|c| now < c.fetched + fresh_for(c)) {
                    return as_route(c.policy);
                }
                match self.refresh(domain, now).await {
                    Ok(c) => as_route(c.policy),
                    Err(e) => pin.map_or(Route::Retry(e), |c| Route::Omxp(c.policy)),
                }
            }
        }
    }
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct ConsistencyBody {
    path: Vec<String>,
}

fn bogus(name: &str) -> Error {
    Error::new(
        Code::Dnssec,
        format!("{name}: DNSSEC validation failed or indeterminate"),
    )
}

pub fn has_kid(p: &Policy, kid: &str) -> bool {
    p.keys
        .iter()
        .chain(&p.retired)
        .chain(&p.revoked)
        .any(|k| k.kid == kid)
}

/// GET with a hard body limit, no redirects (client setting).
pub async fn get_limited(http: &reqwest::Client, url: &str, limit: usize) -> Result<Vec<u8>> {
    let fetch_err = |e: reqwest::Error| Error::new(Code::PolicyFetch, format!("{url}: {e}"));
    let mut resp = http.get(url).send().await.map_err(fetch_err)?;
    if !resp.status().is_success() {
        return Err(Error::new(
            Code::PolicyFetch,
            format!("{url}: HTTP {}", resp.status()),
        ));
    }
    let mut buf = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(fetch_err)? {
        buf.extend_from_slice(&chunk);
        if buf.len() > limit {
            return Err(Error::new(
                Code::TooLarge,
                format!("{url}: larger than {limit} bytes"),
            ));
        }
    }
    Ok(buf)
}
