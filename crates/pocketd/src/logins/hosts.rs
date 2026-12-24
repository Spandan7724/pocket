//! Which hosts a provider's key may be sent to.

use pocket_net::policy::normalize_host;

const PROVIDERS: &str = include_str!("providers.txt");

pub fn known(provider: &str) -> Vec<String> {
    PROVIDERS
        .lines()
        .filter(|l| !l.starts_with('#'))
        .find_map(|l| {
            let mut w = l.split(' ');
            (w.next() == Some(provider)).then(|| w.map(String::from).collect())
        })
        .unwrap_or_default()
}

/// The host of an address from the user's own settings.
pub fn of_url(url: &str) -> Result<String, String> {
    let no = |why: &str| Err(format!("its address {url} {why}"));
    let Some(rest) = url.strip_prefix("https://") else {
        return no("is not an https address");
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.contains('@') {
        return no("has a user name in it");
    }
    let host = match authority.rsplit_once(':') {
        Some((h, "443")) => h,
        Some(_) => return no("has a port other than 443"),
        None => authority,
    };
    let host = normalize_host(host);
    let named = host.contains('.')
        && host.parse::<std::net::IpAddr>().is_err()
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.');
    if named {
        Ok(host)
    } else {
        no("has no host name")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_list_is_sound() {
        assert_eq!(known("anthropic"), ["api.anthropic.com"]);
        assert!(known("nope").is_empty() && known("#").is_empty() && known("").is_empty());
        let mut n = 0;
        for l in PROVIDERS.lines().filter(|l| !l.starts_with('#')) {
            let mut w = l.split(' ');
            w.next().unwrap();
            for h in w {
                assert_eq!(of_url(&format!("https://{h}")).as_deref(), Ok(h), "{l}");
                n += 1;
            }
        }
        assert!(n > 300);
    }

    #[test]
    fn addresses() {
        assert_eq!(
            of_url("https://AI.Example.com:443/v1").as_deref(),
            Ok("ai.example.com")
        );
        for bad in [
            "http://ai.example.com/v1",
            "https://ai.example.com:8443",
            "https://127.0.0.1/v1",
            "https://localhost/v1",
            "https://x@evil.example",
            "https://",
            "https://a b.example",
            "https://*.example.com",
        ] {
            assert!(of_url(bad).is_err(), "{bad}");
        }
    }
}
