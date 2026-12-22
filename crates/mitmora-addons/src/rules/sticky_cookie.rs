//! Sticky cookies: remembers cookies servers set and adds them to matching requests
//! (`stickycookie`, FR-RULE-006).
//!
//! Behaviour ported from mitmproxy `addons/stickycookie.py` (v12.2.3, MIT), with these
//! differences, all following RFC 6265 where mitmproxy does something else:
//!
//! - each `Set-Cookie` field is one cookie (mitmproxy also splits fields at commas, guessing
//!   whether a comma belongs to an `Expires` date);
//! - `Max-Age` takes precedence over `Expires`, and dates are parsed with the RFC 6265
//!   algorithm;
//! - a `Domain` attribute matches the domain and its subdomains, with or without a leading
//!   dot (mitmproxy uses `http.cookiejar` rules, under which `Domain=mitmora.com` does not
//!   match `www.mitmora.com`);
//! - a cookie stops being sent once its `Max-Age`/`Expires` lifetime is over, and a `Secure`
//!   cookie is only sent over HTTPS.
//!
//! Scope: there is one jar per proxy instance, shared by every client the filter matches.
//! The rule is meant for one person debugging their own sessions; on a proxy shared by
//! several people or devices, each would be sent the others' cookies.

use std::net::IpAddr;
use std::sync::Mutex;

use mitmora_filter::Filter;
use mitmora_model::{HttpFlow, RuleOutcome};

use crate::decoding::matches;

/// Where a cookie applies: domain, host-only flag (RFC 6265 §5.3), port and path.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Origin {
    domain: String,
    host_only: bool,
    port: u16,
    path: String,
}

impl Origin {
    fn matches_host(&self, host: &str) -> bool {
        if self.host_only {
            host.eq_ignore_ascii_case(&self.domain)
        } else {
            domain_match(host, &self.domain)
        }
    }
}

/// A remembered cookie.
#[derive(Debug, Clone)]
struct Stored {
    name: String,
    value: String,
    /// When it expires (seconds since the Unix epoch); `None` lasts for the session.
    expires_at: Option<f64>,
    /// Only sent over HTTPS.
    secure: bool,
}

/// The cookies of one origin.
type Cookies = Vec<Stored>;

/// The cookie jar, filled from every response and used for requests the filter matches.
#[derive(Debug)]
pub(crate) struct StickyCookie {
    filter: Filter,
    /// Cookies by origin, each origin's cookies in the order they were first set.
    jar: Mutex<Vec<(Origin, Cookies)>>,
}

impl StickyCookie {
    pub(crate) fn new(filter: Filter) -> Self {
        Self {
            filter,
            jar: Mutex::new(Vec::new()),
        }
    }

    /// Records the cookies of the response.
    pub(crate) fn response(&self, flow: &HttpFlow, now: f64) -> RuleOutcome {
        let Some(response) = &flow.response else {
            return RuleOutcome::NoCookies;
        };
        let mut outcome = RuleOutcome::NoCookies;
        let request = &flow.request;
        let req_host = request.pretty_host();
        let mut jar = self
            .jar
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        for field in response.headers.get_all("set-cookie") {
            let field = String::from_utf8_lossy(field);
            let Some(cookie) = SetCookie::parse(&field, now) else {
                continue;
            };
            let (domain, host_only) = match cookie.domain {
                Some(domain) => (domain.to_ascii_lowercase(), false),
                None => (req_host.to_ascii_lowercase(), true),
            };
            if !host_only && !domain_match(&req_host, &domain) {
                continue;
            }
            let origin = Origin {
                domain,
                host_only,
                port: request.port,
                path: cookie.path.unwrap_or("/").to_owned(),
            };
            let position = jar.iter().position(|(known, _)| *known == origin);
            if cookie.expired {
                if let Some(position) = position {
                    let cookies = &mut jar[position].1;
                    let previous = cookies.len();
                    cookies.retain(|stored| stored.name != cookie.name);
                    if cookies.len() != previous {
                        outcome = RuleOutcome::Applied;
                    }
                    if cookies.is_empty() {
                        jar.remove(position);
                    }
                }
                continue;
            }
            outcome = RuleOutcome::Applied;
            let position = position.unwrap_or_else(|| {
                jar.push((origin, Vec::new()));
                jar.len() - 1
            });
            let cookies = &mut jar[position].1;
            let stored = Stored {
                name: cookie.name.to_owned(),
                value: cookie.value.to_owned(),
                expires_at: cookie.expires_at,
                secure: cookie.secure,
            };
            match cookies.iter_mut().find(|known| known.name == cookie.name) {
                Some(known) => *known = stored,
                None => cookies.push(stored),
            }
        }
        outcome
    }

    /// Whether the sticky-cookie filter requires the request body to decide.
    pub(crate) fn inspects_body(&self) -> bool {
        self.filter.inspects_body()
    }

    /// Replaces the `Cookie` header of a matching request with the remembered cookies that
    /// apply to it, if there are any.
    pub(crate) fn request(&self, flow: &mut HttpFlow, now: f64) -> RuleOutcome {
        if !matches(Some(&self.filter), &*flow) {
            return RuleOutcome::FilterMismatch;
        }
        let request = &flow.request;
        let req_host = request.pretty_host();
        let https = request.scheme.eq_ignore_ascii_case(b"https");
        let path = String::from_utf8_lossy(&request.path);
        let path = path.split(['?', '#']).next().unwrap_or_default();
        let jar = self
            .jar
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let cookies: Vec<String> = jar
            .iter()
            .filter(|(origin, _)| {
                origin.matches_host(&req_host)
                    && origin.port == request.port
                    && path_match(path, &origin.path)
            })
            .flat_map(|(_, cookies)| {
                cookies
                    .iter()
                    .filter(|cookie| cookie.expires_at.is_none_or(|at| at > now))
                    .filter(|cookie| https || !cookie.secure)
                    .map(|cookie| format!("{}={}", cookie.name, cookie.value))
            })
            .collect();
        drop(jar);
        if cookies.is_empty() {
            return RuleOutcome::NoCookies;
        }
        flow.request.headers.set("cookie", cookies.join("; "));
        RuleOutcome::Applied
    }
}

/// The parts of a `Set-Cookie` value the jar needs (RFC 6265 §5.2).
struct SetCookie<'a> {
    name: &'a str,
    value: &'a str,
    domain: Option<&'a str>,
    path: Option<&'a str>,
    /// Whether the cookie is expired already, which deletes it.
    expired: bool,
    /// When it expires, if it says.
    expires_at: Option<f64>,
    /// The `Secure` attribute.
    secure: bool,
}

impl<'a> SetCookie<'a> {
    /// Parses a `Set-Cookie` value received at `now` (seconds since the Unix epoch).
    fn parse(field: &'a str, now: f64) -> Option<Self> {
        let mut parts = field.split(';');
        let (name, value) = parts.next()?.split_once('=')?;
        let mut cookie = Self {
            name: name.trim(),
            value: value.trim(),
            domain: None,
            path: None,
            expired: false,
            expires_at: None,
            secure: false,
        };
        if cookie.name.is_empty() {
            return None;
        }
        let (mut expires, mut max_age) = (None, None);
        for attribute in parts {
            let (key, value) = attribute.split_once('=').unwrap_or((attribute, ""));
            let value = value.trim();
            match key.trim().to_ascii_lowercase().as_str() {
                "domain" if !value.is_empty() => {
                    cookie.domain = Some(value.trim_start_matches('.'));
                }
                "path" if value.starts_with('/') => cookie.path = Some(value),
                "expires" => expires = parse_cookie_date(value).or(expires),
                "max-age" => max_age = value.parse::<i64>().ok().or(max_age),
                "secure" => cookie.secure = true,
                _ => {}
            }
        }
        cookie.expires_at = match (max_age, expires) {
            (Some(seconds), _) => Some(now + seconds as f64),
            (None, Some(expires)) => Some(expires),
            (None, None) => None,
        };
        cookie.expired = cookie.expires_at.is_some_and(|at| at <= now);
        Some(cookie)
    }
}

/// Whether a cookie for `cookie_path` applies to a request for `path` (RFC 6265 §5.1.4).
fn path_match(path: &str, cookie_path: &str) -> bool {
    path.strip_prefix(cookie_path)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with('/') || cookie_path.ends_with('/'))
}

/// Whether `host` is `domain` or one of its subdomains; IP addresses only match themselves
/// (RFC 6265 §5.1.3).
fn domain_match(host: &str, domain: &str) -> bool {
    let domain = domain.trim_start_matches('.');
    if host.eq_ignore_ascii_case(domain) {
        return true;
    }
    host.parse::<IpAddr>().is_err()
        && host.len() > domain.len()
        && host.is_char_boundary(host.len() - domain.len() - 1)
        && host[host.len() - domain.len() - 1..]
            .strip_prefix('.')
            .is_some_and(|suffix| suffix.eq_ignore_ascii_case(domain))
}

/// Parses a cookie date with the lenient RFC 6265 §5.1.1 algorithm; seconds since the Unix
/// epoch.
fn parse_cookie_date(text: &str) -> Option<f64> {
    let (mut time, mut day, mut month, mut year) = (None, None, None, None);
    let is_delimiter = |c: char| matches!(c, '\t' | ' '..='/' | ';'..='@' | '['..='`' | '{'..='~');
    for token in text.split(is_delimiter).filter(|token| !token.is_empty()) {
        if time.is_none()
            && let Some(parsed) = parse_time(token)
        {
            time = Some(parsed);
        } else if day.is_none()
            && let Some(parsed) = leading_number(token, 1, 2)
        {
            day = Some(parsed);
        } else if month.is_none()
            && let Some(parsed) = parse_month(token)
        {
            month = Some(parsed);
        } else if year.is_none()
            && let Some(parsed) = leading_number(token, 2, 4)
        {
            year = Some(parsed);
        }
    }
    let (hour, minute, second) = time?;
    let year = match year? {
        year @ 70..=99 => year + 1900,
        year @ 0..=69 => year + 2000,
        year => year,
    };
    let (day, month) = (day?, month?);
    let valid =
        (1..=31).contains(&day) && year >= 1601 && hour <= 23 && minute <= 59 && second <= 59;
    if !valid {
        return None;
    }
    let days = days_from_civil(i64::from(year), month, day);
    let seconds = days * 86_400 + i64::from(hour * 3600 + minute * 60 + second);
    Some(seconds as f64)
}

/// `hh:mm:ss`, each part one or two digits, optionally followed by non-digits.
fn parse_time(token: &str) -> Option<(u32, u32, u32)> {
    let mut parts = token.splitn(3, ':');
    let hour = exact_number(parts.next()?, 1, 2)?;
    let minute = exact_number(parts.next()?, 1, 2)?;
    let second = leading_number(parts.next()?, 1, 2)?;
    Some((hour, minute, second))
}

/// A token of `min..=max` digits.
fn exact_number(token: &str, min: usize, max: usize) -> Option<u32> {
    let valid = (min..=max).contains(&token.len()) && token.bytes().all(|b| b.is_ascii_digit());
    valid.then(|| token.parse().ok()).flatten()
}

/// `min..=max` digits at the start of a token, optionally followed by non-digits.
fn leading_number(token: &str, min: usize, max: usize) -> Option<u32> {
    let digits = token.bytes().take_while(u8::is_ascii_digit).count();
    exact_number(&token[..digits], min, max)
}

fn parse_month(token: &str) -> Option<u32> {
    const MONTHS: [&str; 12] = [
        "jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec",
    ];
    let prefix = token.get(..3)?.to_ascii_lowercase();
    let index = MONTHS.iter().position(|month| *month == prefix)?;
    u32::try_from(index + 1).ok()
}

/// Days since 1970-01-01 of a proleptic Gregorian date (Howard Hinnant's algorithm).
fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = year.div_euclid(400);
    let year_of_era = year - era * 400;
    let month = i64::from(month);
    let day_of_year =
        (153 * (if month > 2 { month - 3 } else { month + 9 }) + 2) / 5 + i64::from(day) - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era - 719_468
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cookie_dates_follow_rfc_6265() {
        let date = |text| parse_cookie_date(text);
        assert_eq!(date("Thu, 01 Jan 1970 00:00:00 GMT"), Some(0.0));
        assert_eq!(date("Sun, 06 Nov 1994 08:49:37 GMT"), Some(784_111_777.0));
        assert_eq!(date("Sunday, 06-Nov-94 08:49:37 GMT"), Some(784_111_777.0));
        assert_eq!(date("Sun Nov  6 08:49:37 1994"), Some(784_111_777.0));
        assert_eq!(date("Wed, 29 Feb 2040 23:59:59 GMT"), Some(2_214_172_799.0));
        assert_eq!(date("Sun, 06 Nov 1994"), None, "no time");
        assert_eq!(date("Sun, 32 Nov 1994 08:49:37"), None);
        assert_eq!(date("garbage"), None);
    }

    #[test]
    fn domains_match_themselves_and_subdomains() {
        assert!(domain_match("mitmora.com", "mitmora.com"));
        assert!(domain_match("www.Mitmora.com", ".mitmora.com"));
        assert!(domain_match("a.b.mitmora.com", "mitmora.com"));
        assert!(!domain_match("badmitmora.com", "mitmora.com"));
        assert!(!domain_match("mitmora.com", "www.mitmora.com"));
        assert!(!domain_match("1.2.3.4", "2.3.4"));
        assert!(domain_match("1.2.3.4", "1.2.3.4"));
        assert!(!domain_match("中mitmora.com", "mitmora.com"));
    }

    #[test]
    fn paths_match_whole_segments() {
        assert!(path_match("/app", "/app"));
        assert!(path_match("/app/users", "/app"));
        assert!(path_match("/app/users", "/app/"));
        assert!(path_match("/anything", "/"));
        assert!(!path_match("/apple", "/app"));
        assert!(!path_match("/app", "/app/"));
        assert!(!path_match("/", "/app"));
    }

    #[test]
    fn set_cookie_attributes_are_read_case_insensitively() {
        fn parse(field: &str) -> Option<SetCookie<'_>> {
            SetCookie::parse(field, 1000.0)
        }
        let cookie = parse("id = a=b ; DOMAIN=.Mitmora.com; path=/x; Max-Age=0").unwrap();
        assert_eq!((cookie.name, cookie.value), ("id", "a=b"));
        assert_eq!(
            (cookie.domain, cookie.path),
            (Some("Mitmora.com"), Some("/x"))
        );
        assert!(cookie.expired);
        let expired = "s=1; Expires=Thu, 01 Jan 1970 00:00:00 GMT";
        assert!(parse(expired).unwrap().expired);
        assert!(!parse(&format!("{expired}; Max-Age=60")).unwrap().expired);
        assert!(
            !parse("s=1; Expires=Sun, 06 Nov 2094 08:49:37 GMT")
                .unwrap()
                .expired
        );
        assert!(parse("novalue").is_none());
        assert!(parse("=x").is_none());
    }

    #[test]
    fn host_only_cookie_uses_pretty_host_and_is_not_sent_to_subdomains() {
        use bytes::Bytes;
        use mitmora_model::{Body, ClientConn, Headers, Request, Response, ServerConn};

        fn make_req(path: &str, host_header: &str) -> Request {
            let mut headers = Headers::new();
            headers.set("host", host_header.to_owned());
            Request {
                host: "127.0.0.1".to_owned(),
                port: 18080,
                method: Bytes::from_static(b"GET"),
                scheme: Bytes::from_static(b"http"),
                authority: Bytes::new(),
                path: Bytes::copy_from_slice(path.as_bytes()),
                http_version: Bytes::from_static(b"HTTP/1.1"),
                headers,
                body: Body::Empty,
                trailers: None,
                stream: false,
                timestamp_start: None,
                timestamp_end: None,
            }
        }

        let jar = StickyCookie::new(Filter::parse("~all").unwrap());

        let req1 = make_req("/setcookie", "test.local:18080");
        let mut resp1 = Response::new(200, Headers::new(), Vec::new());
        resp1.headers.append("set-cookie", "a=1; Path=/");
        let mut flow1 = HttpFlow::new(
            ClientConn::new(
                "127.0.0.1:1".parse().unwrap(),
                "127.0.0.1:8080".parse().unwrap(),
                0.0,
            ),
            ServerConn::new(None),
            req1,
            0.0,
        );
        flow1.response = Some(resp1);
        jar.response(&flow1, 100.0);

        let mut flow_sub = HttpFlow::new(
            ClientConn::new(
                "127.0.0.1:2".parse().unwrap(),
                "127.0.0.1:8080".parse().unwrap(),
                0.0,
            ),
            ServerConn::new(None),
            make_req("/", "api.test.local:18080"),
            0.0,
        );
        jar.request(&mut flow_sub, 101.0);
        assert!(flow_sub.request.headers.get("cookie").is_none());

        let mut flow_exact = HttpFlow::new(
            ClientConn::new(
                "127.0.0.1:3".parse().unwrap(),
                "127.0.0.1:8080".parse().unwrap(),
                0.0,
            ),
            ServerConn::new(None),
            make_req("/", "test.local:18080"),
            0.0,
        );
        jar.request(&mut flow_exact, 101.0);
        assert_eq!(flow_exact.request.headers.get_str("cookie"), Some("a=1"));
    }
}
