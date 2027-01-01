//! Where a credential may be sent: a scope is `[METHODS ]https://HOST/PATH`.
//!
//! ```text
//! GET https://api.github.com/**
//! GET|POST https://api.github.com/repos/*/*/issues/**
//! https://*.corp.example/api/**            (no methods: any supported method)
//! ```
//!
//! The host is an exact, lowercase name or `*.domain` for every subdomain at any depth, never the apex. The port is
//! always 443. The path is a [`Pattern`].
//!
//! A credential that names no scopes may be sent to any address with any method. A credential that names some is a
//! ceiling: the calls that use it must stay inside it ([`uncovered`] finds what does not).
use crate::pathpat::Pattern;

/// The methods a `call:` and a credential scope can name. `HEAD` and the rest are not forwarded.
pub const METHODS: [&str; 5] = ["GET", "POST", "PUT", "PATCH", "DELETE"];

/// A DNS name as the broker accepts it: at least two labels, a TLD of letters, labels of 1 to 63 letters, digits or
/// `-` that do not start or end with `-`.
pub fn dns_name(name: &str) -> bool {
    name.len() <= 253
        && name.contains('.')
        && name
            .rsplit('.')
            .next()
            .is_some_and(|t| t.bytes().all(|b| b.is_ascii_alphabetic()))
        && name.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

/// Check a host as written in a scope: an exact lowercase name, or `*.` and a name.
pub fn check_host(host: &str) -> Result<(), String> {
    let name = host.strip_prefix("*.").unwrap_or(host);
    if host.contains(['@', ':', '/']) {
        return Err("write only the host name: no user, port or path in it".into());
    }
    if name != name.to_ascii_lowercase() {
        return Err("write the host name in lowercase".into());
    }
    if !dns_name(name) {
        return Err(if host.contains('*') {
            "a wildcard host is `*.` and a name with a dot, such as `*.example.org`".into()
        } else {
            format!("{host:?} is not a DNS name such as api.example.org")
        });
    }
    Ok(())
}

/// `*.example.org` matches `a.example.org` and `a.b.example.org`, not `example.org`. Names compare without case.
pub fn host_matches(pattern: &str, host: &str) -> bool {
    match pattern.strip_prefix('*') {
        Some(suffix) => {
            host.len() > suffix.len()
                && host
                    .get(host.len() - suffix.len()..)
                    .is_some_and(|tail| tail.eq_ignore_ascii_case(suffix))
        }
        None => host.eq_ignore_ascii_case(pattern),
    }
}

/// Whether every host that `inner` matches is matched by `outer`.
pub fn host_covers(outer: &str, inner: &str) -> bool {
    match (outer.strip_prefix("*."), inner.strip_prefix("*.")) {
        (None, None) => outer == inner,
        (None, Some(_)) => false,
        (Some(_), None) => host_matches(outer, inner),
        (Some(a), Some(b)) => b == a || b.ends_with(&format!(".{a}")),
    }
}

/// `GET|POST` as a list, in the order of [`METHODS`], without repeats.
pub fn parse_methods(text: &str) -> Result<Vec<String>, String> {
    let mut found = Vec::new();
    for word in text.split('|') {
        let method = word.trim().to_ascii_uppercase();
        if !METHODS.contains(&method.as_str()) {
            return Err(format!(
                "{word:?} is not a method a call or a credential can use; use {}",
                METHODS.join(", ")
            ));
        }
        if !found.contains(&method) {
            found.push(method);
        }
    }
    found.sort_by_key(|m| METHODS.iter().position(|x| x == m));
    Ok(found)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Scope {
    /// Empty means every method in [`METHODS`].
    pub methods: Vec<String>,
    pub host: String,
    pub path: Pattern,
}

impl Scope {
    pub fn parse(text: &str) -> Result<Self, String> {
        let text = text.trim();
        let (methods, url) = match text.split_once(char::is_whitespace) {
            Some((first, rest)) if !first.contains("://") => (parse_methods(first)?, rest.trim()),
            _ => (Vec::new(), text),
        };
        let rest = url.strip_prefix("https://").ok_or_else(|| {
            format!("a scope is `[METHODS ]https://HOST/PATH`, for example `GET https://api.github.com/**`; got {text:?}")
        })?;
        let (host, path) = match rest.find('/') {
            Some(i) => (&rest[..i], &rest[i..]),
            None => {
                return Err(format!(
                    "a scope names its path: write https://{rest}/** for the whole host, or the path of the operation"
                ))
            }
        };
        check_host(host)?;
        Ok(Self {
            methods,
            host: host.to_owned(),
            path: Pattern::parse(path)?,
        })
    }

    pub fn text(&self) -> String {
        let methods = if self.methods.is_empty() {
            String::new()
        } else {
            format!("{} ", self.methods.join("|"))
        };
        format!("{methods}https://{}{}", self.host, self.path)
    }

    pub fn allows_method(&self, method: &str) -> bool {
        if self.methods.is_empty() {
            METHODS.contains(&method)
        } else {
            self.methods.iter().any(|m| m == method)
        }
    }

    /// Whether a request with this method, host and path is inside the scope.
    pub fn matches(&self, method: &str, host: &str, path: &str) -> bool {
        self.allows_method(method) && host_matches(&self.host, host) && self.path.matches(path)
    }

    /// Whether everything that `other` allows is also allowed here.
    pub fn covers(&self, other: &Scope) -> bool {
        let all = |s: &Scope| -> Vec<String> {
            if s.methods.is_empty() {
                METHODS.iter().map(|m| (*m).to_owned()).collect()
            } else {
                s.methods.clone()
            }
        };
        let mine = all(self);
        all(other).iter().all(|m| mine.contains(m))
            && host_covers(&self.host, &other.host)
            && self.path.covers(&other.path)
    }

    /// A scope that reaches much further than one API: any method, or every subdomain of a domain.
    pub fn is_broad(&self) -> bool {
        self.methods.is_empty() || self.host.starts_with("*.")
    }
}

/// Whether a credential with these scopes may be sent with a request. A credential that names no scopes may be sent
/// anywhere, with any method.
pub fn permits(scopes: &[Scope], method: &str, host: &str, path: &str) -> bool {
    if scopes.is_empty() {
        METHODS.contains(&method)
    } else {
        scopes.iter().any(|scope| scope.matches(method, host, path))
    }
}

/// What a rule sends that no scope allows: the methods that none of the scopes covers for this host and path, or `None`
/// when every method is covered. Each method is looked at alone, so `GET` and `POST` scopes together allow a `GET|POST`
/// call. A path is compared with one scope at a time, so the answer can be a finding too many, never one too few. No
/// scopes at all allow everything, so nothing is left over.
pub fn uncovered(allowed: &[Scope], need: &Scope) -> Option<Scope> {
    if allowed.is_empty() {
        return None;
    }
    let methods: Vec<String> = if need.methods.is_empty() {
        METHODS.iter().map(|m| (*m).to_owned()).collect()
    } else {
        need.methods.clone()
    };
    let refused: Vec<String> = methods
        .into_iter()
        .filter(|method| {
            let one = Scope {
                methods: vec![method.clone()],
                host: need.host.clone(),
                path: need.path.clone(),
            };
            !allowed.iter().any(|scope| scope.covers(&one))
        })
        .collect();
    (!refused.is_empty()).then(|| Scope {
        methods: if refused.len() == METHODS.len() { Vec::new() } else { refused },
        host: need.host.clone(),
        path: need.path.clone(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scope(text: &str) -> Scope {
        Scope::parse(text).unwrap_or_else(|e| panic!("{text}: {e}"))
    }

    #[test]
    fn scopes_match_method_host_and_path_together() {
        let s = scope("GET|POST https://api.github.com/repos/*/*/issues/**");
        assert!(s.matches("GET", "api.github.com", "/repos/o/r/issues"));
        assert!(s.matches("POST", "api.github.com", "/repos/o/r/issues/1/comments"));
        assert!(!s.matches("DELETE", "api.github.com", "/repos/o/r/issues"));
        assert!(!s.matches("GET", "uploads.github.com", "/repos/o/r/issues"));
        assert!(!s.matches("GET", "api.github.com.evil.org", "/repos/o/r/issues"));
        assert!(!s.matches("GET", "api.github.com", "/repos/o/r/pulls"));
        let open = scope("https://api.example.org/**");
        for method in METHODS {
            assert!(open.matches(method, "api.example.org", "/"));
        }
        assert!(!open.matches("HEAD", "api.example.org", "/") && !open.matches("TRACE", "api.example.org", "/"));
    }

    #[test]
    fn a_wildcard_host_is_every_subdomain_and_never_the_apex() {
        let s = scope("GET https://*.corp.example/api/**");
        assert!(s.matches("GET", "a.corp.example", "/api/x") && s.matches("GET", "a.b.corp.example", "/api"));
        assert!(!s.matches("GET", "corp.example", "/api") && !s.matches("GET", "evilcorp.example", "/api"));
        assert!(!s.matches("GET", "a.corp.example.evil.org", "/api"));
        assert!(host_matches("*.Example.org", "A.example.ORG"));
    }

    #[test]
    fn scopes_format_the_way_they_parse() {
        for text in [
            "GET https://api.github.com/**",
            "GET|POST https://api.github.com/repos/*/*/issues/**",
            "https://api.example.org/",
            "DELETE https://*.corp.example/x/",
        ] {
            assert_eq!(scope(text).text(), text);
        }
        assert_eq!(scope("post|get https://a.org/x").text(), "GET|POST https://a.org/x");
    }

    #[test]
    fn mistakes_say_what_to_write() {
        for (text, needle) in [
            ("GET api.github.com/**", "[METHODS ]https://HOST/PATH"),
            ("GET http://api.github.com/**", "[METHODS ]https://HOST/PATH"),
            ("GET https://api.github.com", "names its path"),
            ("GET https://api.github.com:443/x", "no user, port or path"),
            ("GET https://user@api.github.com/x", "no user, port or path"),
            ("GET https://API.github.com/x", "lowercase"),
            ("GET https://*/x", "`*.`"),
            ("GET https://*.org/x", "`*.`"),
            ("GET https://a.*.org/x", "`*.`"),
            ("GET https://localhost/x", "not a DNS name"),
            ("FETCH https://api.github.com/x", "not a method"),
            ("HEAD https://api.github.com/x", "not a method"),
            ("GET|| https://api.github.com/x", "not a method"),
            ("GET https://api.github.com/x*", "whole segment"),
            ("GET https://api.github.com/x?y=1", "no `?`"),
        ] {
            let error = Scope::parse(text).expect_err(text);
            assert!(error.contains(needle), "{text:?}: {error}");
        }
    }

    #[test]
    fn covers_compares_method_host_and_path() {
        let all = scope("https://*.example.org/**");
        let api = scope("GET|POST https://api.example.org/v1/**");
        assert!(all.covers(&api) && !api.covers(&all));
        assert!(scope("GET https://a.org/**").covers(&scope("GET https://a.org/x/*")));
        assert!(!scope("GET https://a.org/**").covers(&scope("POST https://a.org/x")));
        assert!(!scope("GET https://a.org/x/*").covers(&scope("GET https://a.org/x/**")));
        assert!(!scope("GET https://a.org/**").covers(&scope("GET https://b.org/x")));
        assert!(!scope("GET https://*.a.org/**").covers(&scope("GET https://a.org/x")));
        assert!(scope("GET https://*.a.org/**").covers(&scope("GET https://*.b.a.org/x")));
        assert!(!scope("GET https://*.b.a.org/**").covers(&scope("GET https://*.a.org/x")));
        assert!(scope("https://a.org/**").covers(&scope("GET|POST|PUT|PATCH|DELETE https://a.org/x")));
    }

    #[test]
    fn no_scopes_allow_any_address_and_method_but_only_the_ones_that_are_forwarded() {
        for method in METHODS {
            assert!(permits(&[], method, "any.example.org", "/any/path"), "{method}");
        }
        assert!(!permits(&[], "HEAD", "a.org", "/") && !permits(&[], "TRACE", "a.org", "/"));
        assert_eq!(uncovered(&[], &scope("DELETE https://a.org/**")), None);
        let one = [scope("GET https://a.org/x/**")];
        assert!(permits(&one, "GET", "a.org", "/x/y") && !permits(&one, "GET", "a.org", "/y") && !permits(&one, "POST", "a.org", "/x/y"));
        assert_eq!(uncovered(&one, &scope("GET|POST https://a.org/x/y")).map(|s| s.text()), Some("POST https://a.org/x/y".into()));
    }

    #[test]
    fn broad_scopes_are_the_ones_worth_a_second_look() {
        assert!(scope("https://a.org/v1/x").is_broad());
        assert!(scope("GET https://*.a.org/v1").is_broad());
        assert!(!scope("GET https://a.org/**").is_broad());
        assert!(!scope("GET https://a.org/v1/**").is_broad());
        assert!(!scope("GET|POST https://a.org/v1/x").is_broad());
    }

    #[test]
    fn methods_are_listed_once_in_a_fixed_order() {
        assert_eq!(parse_methods("post|GET|get").unwrap(), ["GET", "POST"]);
        assert!(parse_methods("").is_err());
    }
}
