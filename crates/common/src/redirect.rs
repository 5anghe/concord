//! Shared RFC 6454 origin comparison and sticky cross-origin redirect header policy.

/// Strict RFC 6454 origin tuple (`scheme`, `host`, effective `port`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RedirectOrigin {
    scheme: String,
    host: String,
    port: u16,
}

impl RedirectOrigin {
    pub fn new(scheme: &str, host: &str, port: u16) -> Self {
        let host = host.trim_start_matches('[').trim_end_matches(']');
        RedirectOrigin {
            scheme: scheme.to_ascii_lowercase(),
            host: host.to_ascii_lowercase(),
            port,
        }
    }
}

/// HTTP redirect statuses followed by downloads, active probes and script fetches.
pub fn is_redirect_status(status: u16) -> bool {
    matches!(status, 301 | 302 | 303 | 307 | 308)
}

/// Non-credential negotiation headers kept when a redirect crosses origin boundaries.
/// Everything else — including Go's six sensitive headers (`Authorization`, `WWW-Authenticate`,
/// `Cookie`, `Cookie2`, `Proxy-Authorization`, `Proxy-Authenticate`), `Host`, and all custom
/// headers — is stripped.
pub fn is_safe_cross_origin_header(name: &str) -> bool {
    name.eq_ignore_ascii_case("user-agent")
        || name.eq_ignore_ascii_case("accept")
        || name.eq_ignore_ascii_case("accept-encoding")
        || name.eq_ignore_ascii_case("accept-language")
}

#[derive(Clone, Debug)]
enum ScopeState<V> {
    SameOrigin {
        origin: RedirectOrigin,
        headers: Vec<(String, V)>,
    },
    CrossOrigin {
        headers: Vec<(String, V)>,
    },
}

/// Owns a request's headers together with its redirect origin state so a cross-origin hop
/// atomically strips non-allowlisted headers and transitions stickily to `CrossOrigin`.
/// Callers can only inspect headers or narrow them further; credentials cannot be re-injected.
#[derive(Clone, Debug)]
pub struct HeaderScope<V> {
    state: ScopeState<V>,
}

impl<V> HeaderScope<V> {
    pub fn new(origin: RedirectOrigin, headers: Vec<(String, V)>) -> Self {
        HeaderScope {
            state: ScopeState::SameOrigin { origin, headers },
        }
    }

    pub fn headers(&self) -> &[(String, V)] {
        match &self.state {
            ScopeState::SameOrigin { headers, .. } | ScopeState::CrossOrigin { headers } => headers,
        }
    }

    /// Removes headers rejected by `keep` (e.g., `Content-*` when 301/302/303 switches to GET).
    pub fn retain_headers(&mut self, mut keep: impl FnMut(&str) -> bool) {
        let headers = match &mut self.state {
            ScopeState::SameOrigin { headers, .. } | ScopeState::CrossOrigin { headers } => headers,
        };
        headers.retain(|(name, _)| keep(name));
    }

    /// Advances to `next`, atomically stripping non-allowlisted headers on the first cross-origin
    /// hop and locking the scope in `CrossOrigin` for all subsequent hops.
    pub fn advance(&mut self, next: &RedirectOrigin) {
        let mut headers = match &mut self.state {
            ScopeState::SameOrigin { origin, headers } if origin != next => std::mem::take(headers),
            _ => return,
        };
        headers.retain(|(name, _)| is_safe_cross_origin_header(name));
        self.state = ScopeState::CrossOrigin { headers };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn origin_requires_matching_scheme_host_and_port_individually() {
        let base = RedirectOrigin::new("https", "Example.Test", 8443);
        assert_eq!(base, RedirectOrigin::new("HTTPS", "example.test", 8443));
        // Scheme-only change with identical host and explicit port must be cross-origin.
        assert_ne!(base, RedirectOrigin::new("http", "example.test", 8443));
        assert_ne!(base, RedirectOrigin::new("https", "sub.example.test", 8443));
        assert_ne!(base, RedirectOrigin::new("https", "other.test", 8443));
        assert_ne!(base, RedirectOrigin::new("https", "example.test", 443));
    }

    #[test]
    fn header_scope_strips_atomically_and_stays_cross_origin_on_bounce() {
        let origin = RedirectOrigin::new("https", "a.test", 8443);
        let scheme_only = RedirectOrigin::new("http", "a.test", 8443);
        let initial: Vec<(String, String)> = vec![
            ("User-Agent".into(), "ua".into()),
            ("Accept".into(), "*/*".into()),
            ("Accept-Encoding".into(), "gzip".into()),
            ("Accept-Language".into(), "en".into()),
            ("Authorization".into(), "Bearer s".into()),
            ("WWW-Authenticate".into(), "Basic".into()),
            ("Cookie".into(), "a=1".into()),
            ("Cookie2".into(), "b=2".into()),
            ("Proxy-Authorization".into(), "Basic x".into()),
            ("Proxy-Authenticate".into(), "Basic".into()),
            ("X-API-Key".into(), "k".into()),
        ];
        let mut scope = HeaderScope::new(origin.clone(), initial);
        scope.advance(&origin);
        assert_eq!(scope.headers().len(), 11);

        scope.advance(&scheme_only);
        let kept: Vec<&str> = scope.headers().iter().map(|(k, _)| k.as_str()).collect();
        assert_eq!(
            kept,
            ["User-Agent", "Accept", "Accept-Encoding", "Accept-Language"]
        );

        scope.advance(&origin);
        assert_eq!(scope.headers().len(), 4);
    }
}
