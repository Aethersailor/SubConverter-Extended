use crate::state::{ARCH, Build, hex, version};
use anyhow::{Context, Result, bail, ensure};
use chrono::DateTime;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{
    collections::HashSet,
    fs::File,
    io::{Read, Seek, Write},
    path::Path,
    time::{Duration, Instant},
};

const REPO: &str = "Aethersailor/SubConverter-Extended";
const MANIFEST: &str = "RELEASE-MANIFEST.json";
const MAX_MANIFEST: u64 = 1 << 20;
const MAX_ARCHIVE: u64 = 512 << 20;

#[derive(Deserialize)]
struct Api {
    tag_name: String,
    html_url: String,
    published_at: String,
    draft: bool,
    prerelease: bool,
    // Establish the release identity before inspecting individual assets.
    // A missing digest must not downgrade a verified release to a weak source.
    #[serde(default)]
    assets: serde_json::Value,
}

impl Api {
    fn asset(&self, name: &str) -> Result<(&str, u64)> {
        let mut matches = self
            .assets
            .as_array()
            .context("missing Release assets")?
            .iter()
            .filter(|asset| asset["name"].as_str() == Some(name));
        let asset = matches
            .next()
            .with_context(|| format!("missing Release asset {name}"))?;
        ensure!(matches.next().is_none(), "duplicate Release asset {name}");
        ensure!(
            asset["browser_download_url"] == release_url(&self.tag_name, name),
            "unexpected asset URL"
        );
        let digest = asset["digest"].as_str().context("missing asset digest")?;
        let digest = digest.strip_prefix("sha256:").unwrap_or(digest);
        let size = asset["size"].as_u64().context("invalid asset size")?;
        ensure!(
            hex(digest, 64) && size > 0,
            "invalid GitHub asset metadata for {name}"
        );
        Ok((digest, size))
    }
}

#[derive(Deserialize)]
struct Manifest {
    schema: u8,
    version: String,
    revision: String,
    build_date: String,
    tag: String,
    assets: Vec<Asset>,
}
#[derive(Deserialize)]
struct Asset {
    name: String,
    size: u64,
    sha256: String,
}

pub struct Release {
    pub build: Build,
    pub metadata_source: String,
    pub download_source: String,
    asset: Asset,
}

fn asset_name(tag: &str) -> String {
    let suffix = if cfg!(windows) { "zip" } else { "tar.gz" };
    format!(
        "SubConverter-Extended-{tag}-{}-{ARCH}.{suffix}",
        std::env::consts::OS
    )
}

fn release_url(tag: &str, name: &str) -> String {
    format!("https://github.com/{REPO}/releases/download/{tag}/{name}")
}

fn parse_manifest(raw: &[u8], source: &str, api: Option<(&Api, &str)>) -> Result<Release> {
    let m: Manifest = serde_json::from_slice(raw)?;
    ensure!(
        m.schema == 1 && m.version == m.tag,
        "invalid Release manifest schema or tag"
    );
    let build = Build {
        version: m.version,
        revision: m.revision,
        build_date: m.build_date,
    };
    build.validate(false)?;
    let mut seen = HashSet::new();
    for a in &m.assets {
        ensure!(
            !a.name.is_empty() && seen.insert(&a.name) && a.size > 0 && hex(&a.sha256, 64),
            "invalid or duplicate manifest asset"
        );
    }
    let name = asset_name(&build.version);
    let asset = m
        .assets
        .into_iter()
        .find(|a| a.name == name)
        .context("portable archive missing from Release manifest")?;
    ensure!(
        asset.size <= MAX_ARCHIVE,
        "portable archive exceeds download limit"
    );
    let metadata_source = if let Some((api, api_source)) = api {
        let (sha, size) = api.asset(&name)?;
        ensure!(
            api.tag_name == build.version && asset.sha256 == sha && asset.size == size,
            "GitHub API and Release manifest disagree"
        );
        api_source.into()
    } else {
        format!("{source}-release-manifest")
    };
    Ok(Release {
        build,
        asset,
        metadata_source,
        download_source: source.into(),
    })
}

pub struct Client<'a> {
    mode: &'a str,
    agent: ureq::Agent,
    deadline: Instant,
}

impl<'a> Client<'a> {
    pub fn new(mode: &'a str, install: bool) -> Self {
        let config = ureq::Agent::config_builder()
            .user_agent("SubConverter-Extended-Portable-Updater/1")
            .https_only(true)
            .max_redirects(9);
        Self {
            mode,
            agent: config.build().into(),
            deadline: Instant::now() + Duration::from_secs(if install { 600 } else { 180 }),
        }
    }

    fn request(&self, source: &str, url: &str) -> Result<ureq::Body> {
        let target = match source {
            "ghfast" => format!("https://ghfast.top/{url}"),
            "gh-proxy" => format!("https://gh-proxy.com/{url}"),
            "yylx" => format!("https://git.yylx.win/{url}"),
            "direct" => url.to_owned(),
            _ => bail!("unsupported proxy mode"),
        };
        let remaining = self
            .deadline
            .checked_duration_since(Instant::now())
            .context("Release request timed out")?;
        let response = self
            .agent
            .get(target)
            .config()
            .timeout_global(Some(remaining.min(Duration::from_secs(300))))
            .build()
            .header("Accept", "application/vnd.github+json")
            .header("X-GitHub-Api-Version", "2022-11-28")
            .call()?;
        ensure!(
            response.status().is_success(),
            "unexpected HTTP status {}",
            response.status()
        );
        Ok(response.into_body())
    }

    fn bytes(&self, source: &str, url: &str, maximum: u64) -> Result<Vec<u8>> {
        let mut bytes = Vec::new();
        self.request(source, url)?
            .into_reader()
            .take(maximum + 1)
            .read_to_end(&mut bytes)?;
        ensure!(bytes.len() as u64 <= maximum, "oversized response");
        Ok(bytes)
    }

    fn try_sources<T>(&self, api: bool, mut attempt: impl FnMut(&str) -> Result<T>) -> Result<T> {
        let sources: &[&str] = match self.mode {
            "auto" if api => &["gh-proxy", "yylx", "direct"],
            "auto" => &["ghfast", "gh-proxy", "yylx", "direct"],
            _ => std::slice::from_ref(&self.mode),
        };
        let mut failures = Vec::new();
        for source in sources {
            match attempt(source) {
                Ok(result) => return Ok(result),
                Err(err) => failures.push(format!("{source}: {err}")),
            }
        }
        bail!("all Release sources failed: {}", failures.join("; "))
    }

    pub fn resolve(&self) -> Result<Release> {
        let mut validated = false;
        let api_url = format!("https://api.github.com/repos/{REPO}/releases/latest");
        let result = self.try_sources(true, |source| {
            let api: Api = serde_json::from_slice(&self.bytes(source, &api_url, 4 << 20)?)?;
            version(&api.tag_name)?;
            ensure!(
                !api.draft
                    && !api.prerelease
                    && api.html_url
                        == format!("https://github.com/{REPO}/releases/tag/{}", api.tag_name)
                    && DateTime::parse_from_rfc3339(&api.published_at).is_ok(),
                "invalid latest Release metadata"
            );
            // Once the API identifies a stable release, never fall back to a
            // manifest lacking its independent size and digest.
            validated = true;
            api.asset(&asset_name(&api.tag_name))?;
            let (sha, size) = api.asset(MANIFEST)?;
            ensure!(size <= MAX_MANIFEST, "oversized Release manifest");
            self.try_sources(false, |mirror| {
                let bytes = self.bytes(mirror, &release_url(&api.tag_name, MANIFEST), size)?;
                ensure!(
                    bytes.len() as u64 == size && format!("{:x}", Sha256::digest(&bytes)) == sha,
                    "manifest size or digest mismatch"
                );
                parse_manifest(&bytes, mirror, Some((&api, source)))
            })
        });
        if validated {
            return result;
        }
        let url = format!("https://github.com/{REPO}/releases/latest/download/{MANIFEST}");
        self.try_sources(false, |source| {
            parse_manifest(&self.bytes(source, &url, MAX_MANIFEST)?, source, None)
        })
    }

    pub fn download(&self, release: &mut Release, dir: &Path) -> Result<File> {
        let url = release_url(&release.build.version, &release.asset.name);
        self.try_sources(false, |source| {
            // The OS releases the archive even when the updater is killed.
            let mut file = tempfile::tempfile_in(dir)?;
            let size = release.asset.size;
            let mut body = self.request(source, &url)?.into_reader().take(size + 1);
            let mut hash = Sha256::new();
            let mut buffer = [0u8; 65536];
            let mut total = 0;
            loop {
                let count = body.read(&mut buffer)?;
                if count == 0 {
                    break;
                }
                total += count as u64;
                hash.update(&buffer[..count]);
                file.write_all(&buffer[..count])?;
            }
            ensure!(
                total == size && format!("{:x}", hash.finalize()) == release.asset.sha256,
                "archive size or SHA-256 mismatch"
            );
            file.sync_all()?;
            file.rewind()?;
            release.download_source = source.into();
            Ok(file)
        })
    }
}
