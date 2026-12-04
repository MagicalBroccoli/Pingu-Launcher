//! GitHub's release pages, read by the launcher itself: no `curl`, no token and no API limit.

use std::fmt;
use std::time::Duration;

use crate::sys::Sys;

/// Why a release could not be looked up, downloaded or installed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Failure {
    /// GitHub could not be reached, or it refused or could not answer the request.
    Network(String),
    /// This machine, or what GitHub sent, was not usable.
    Local(String),
}

impl fmt::Display for Failure {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (Self::Network(message) | Self::Local(message)) = self;
        formatter.write_str(message)
    }
}

/// A newer release than the installed one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Update {
    pub installed: String,
    pub latest: String,
}

/// An HTTP client for GitHub's release pages. Looking up the latest release must not follow its
/// redirect, because the redirect is the answer.
fn agent(sys: &Sys, seconds: u64, follow_redirects: bool) -> ureq::Agent {
    let https = sys.github_url.starts_with("https://");
    let mut config = ureq::Agent::config_builder()
        .user_agent(concat!("pingu-launcher/", env!("CARGO_PKG_VERSION")))
        .https_only(https)
        .timeout_connect(Some(Duration::from_secs(5)))
        .timeout_global(Some(Duration::from_secs(seconds)));
    if !follow_redirects {
        config = config
            .max_redirects(0)
            .max_redirects_will_error(false)
            .http_status_as_error(false);
    }
    if !https {
        // Only a local test server is not served over https, and it is never behind a proxy.
        config = config.proxy(None);
    }
    ureq::Agent::new_with_config(config.build())
}

/// The tag in the address that `releases/latest` redirects to.
fn tag_from_location(location: &str) -> Option<String> {
    let (_, tag) = location.rsplit_once("/releases/tag/")?;
    let tag = tag.split(['?', '#']).next()?;
    // The tag becomes part of a download address, so only a plain one is accepted.
    let plain = !tag.is_empty()
        && tag
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | '+'));
    plain.then(|| tag.to_string())
}

/// GitHub's web page of the latest release of `repository` redirects to the page of its tag.
/// Unlike the API it has no hourly limit per address, so every start can ask.
pub fn latest_tag(sys: &Sys, repository: &str, title: &str) -> Result<String, Failure> {
    let url = format!("{}/{repository}/releases/latest", sys.github_url);
    let response = agent(sys, 10, false).get(&url).call().map_err(|error| {
        Failure::Network(format!(
            "Cannot look up the latest {title} release: {error}"
        ))
    })?;
    let status = response.status();
    if !status.is_redirection() {
        return Err(Failure::Network(format!(
            "Cannot look up the latest {title} release: GitHub answered {status}."
        )));
    }
    let location = response
        .headers()
        .get("location")
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default();
    tag_from_location(location).ok_or_else(|| {
        Failure::Network(format!(
            "Cannot look up the latest {title} release: GitHub names no usable release tag ({location:?})."
        ))
    })
}

/// The body of `url`, following redirects (release assets live on a CDN), at most `limit` bytes.
pub fn fetch(sys: &Sys, url: &str, limit: u64, seconds: u64) -> Result<Vec<u8>, ureq::Error> {
    agent(sys, seconds, true)
        .get(url)
        .call()?
        .into_body()
        .with_config()
        .limit(limit)
        .read_to_vec()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_tag_comes_from_the_redirect_of_the_latest_release() {
        for (location, tag) in [
            (
                "https://github.com/brcly/linuwux-runtime/releases/tag/v26.09.28.4",
                Some("v26.09.28.4"),
            ),
            ("/Lumice/artitux/releases/tag/v1.1.2?x=1", Some("v1.1.2")),
            (
                "/Lumice/artitux/releases/tag/1.0.0-rc.1+b2#top",
                Some("1.0.0-rc.1+b2"),
            ),
            // A repository without a release redirects to the list of releases.
            ("https://github.com/Lumice/artitux/releases", None),
            ("/Lumice/artitux/releases/tag/", None),
            // The tag must not change the address it is put into.
            ("/Lumice/artitux/releases/tag/v1/../evil", None),
            ("/Lumice/artitux/releases/tag/v1%2F..", None),
            ("", None),
        ] {
            assert_eq!(tag_from_location(location).as_deref(), tag, "{location}");
        }
    }
}
