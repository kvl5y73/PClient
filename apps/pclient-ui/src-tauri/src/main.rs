#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::path::PathBuf;

use pclient_core::{AuthRef, Config, Credentials};
use pclient_ipc::{Client, ProxyCredential, Request, Response, SessionProfile, Status};
use serde::Serialize;
use tauri::{AppHandle, Manager};
use zeroize::Zeroizing;

const KEYRING_SERVICE: &str = "io.pclient.desktop";

#[derive(Serialize)]
struct ServiceStatusView {
    available: bool,
    status: Option<Status>,
    error: Option<String>,
}

#[derive(Serialize)]
struct ProfileView {
    config_path: String,
    default_chain: String,
    chains: Vec<ChainView>,
    warnings: Vec<String>,
}

#[derive(Serialize)]
struct ChainView {
    id: String,
    name: String,
    hops: Vec<HopView>,
}

#[derive(Serialize)]
struct HopView {
    index: usize,
    protocol: String,
    endpoint: String,
    auth: Option<AuthView>,
}

#[derive(Serialize)]
struct AuthView {
    scheme: &'static str,
    account: String,
    stored: bool,
}

#[tauri::command]
fn default_config_path(app: AppHandle) -> Result<String, String> {
    if let Some(path) = std::env::var_os("PCLIENT_CONFIG") {
        return Ok(PathBuf::from(path).to_string_lossy().into_owned());
    }

    let base = app
        .path()
        .app_config_dir()
        .map_err(|error| format!("cannot locate the user configuration directory: {error}"))?;
    Ok(base.join("pclient.toml").to_string_lossy().into_owned())
}

#[tauri::command]
async fn get_status() -> ServiceStatusView {
    match Client::service().request(Request::GetStatus).await {
        Ok(Response::Status(status)) => ServiceStatusView {
            available: true,
            status: Some(status),
            error: None,
        },
        Ok(Response::Error { message, .. }) => ServiceStatusView {
            available: true,
            status: None,
            error: Some(message),
        },
        Ok(_) => ServiceStatusView {
            available: true,
            status: None,
            error: Some("the service returned an unexpected status reply".to_owned()),
        },
        Err(error) => ServiceStatusView {
            available: false,
            status: None,
            error: Some(format!("{error:#}")),
        },
    }
}

#[tauri::command]
fn load_profile(config_path: String) -> Result<ProfileView, String> {
    let config = load_config(&config_path)?;
    let warnings = config.warnings();
    let mut chains = Vec::with_capacity(config.chains.len());
    for definition in &config.chains {
        let chain = config
            .chain(Some(&definition.id))
            .map_err(|error| format!("validating chain '{}': {error}", definition.id))?;
        let mut hops = Vec::with_capacity(chain.hops.len());
        for (index, hop) in chain.hops.iter().enumerate() {
            let auth = hop.auth.as_ref().map(|auth| match auth {
                AuthRef::Env(name) => AuthView {
                    scheme: "env",
                    account: name.clone(),
                    stored: std::env::var_os(name).is_some(),
                },
                AuthRef::Keyring(account) => AuthView {
                    scheme: "keyring",
                    account: account.clone(),
                    stored: keyring_stored(account),
                },
            });
            hops.push(HopView {
                index: index + 1,
                protocol: hop.protocol.to_string(),
                endpoint: hop.endpoint(),
                auth,
            });
        }
        chains.push(ChainView {
            id: chain.id,
            name: chain.name,
            hops,
        });
    }

    Ok(ProfileView {
        config_path,
        default_chain: config.default_chain,
        chains,
        warnings,
    })
}

#[tauri::command]
fn save_credential(
    config_path: String,
    chain_id: String,
    hop_index: usize,
    username: String,
    password: String,
) -> Result<(), String> {
    let config = load_config(&config_path)?;
    let chain = config
        .chain(Some(&chain_id))
        .map_err(|error| format!("selecting chain '{chain_id}': {error}"))?;
    let hop = chain
        .hops
        .get(hop_index)
        .ok_or_else(|| "the selected proxy hop does not exist".to_owned())?;
    let Some(AuthRef::Keyring(account)) = &hop.auth else {
        return Err("this hop does not use a keyring credential reference".to_owned());
    };

    Credentials::new(username.as_str(), password.as_str())
        .map_err(|error| format!("invalid proxy credential: {error}"))?;
    let value = Zeroizing::new(format!("{username}:{password}"));
    keyring_entry(account)?
        .set_password(value.as_str())
        .map_err(|error| format!("storing the keyring credential: {error}"))?;
    Ok(())
}

#[tauri::command]
fn clear_credential(config_path: String, chain_id: String, hop_index: usize) -> Result<(), String> {
    let config = load_config(&config_path)?;
    let chain = config
        .chain(Some(&chain_id))
        .map_err(|error| format!("selecting chain '{chain_id}': {error}"))?;
    let hop = chain
        .hops
        .get(hop_index)
        .ok_or_else(|| "the selected proxy hop does not exist".to_owned())?;
    let Some(AuthRef::Keyring(account)) = &hop.auth else {
        return Err("this hop does not use a keyring credential reference".to_owned());
    };

    match keyring_entry(account)?.delete_credential() {
        Ok(()) => Ok(()),
        Err(keyring::Error::NoEntry) => Ok(()),
        Err(error) => Err(format!("deleting the keyring credential: {error}")),
    }
}

#[tauri::command]
async fn connect(config_path: String, chain_id: String) -> Result<(), String> {
    let config = load_config(&config_path)?;
    let chain = config
        .chain(Some(&chain_id))
        .map_err(|error| format!("selecting chain '{chain_id}': {error}"))?;
    if chain.hops.iter().any(|hop| hop.tls_ca_file.is_some()) {
        return Err(
            "desktop profiles cannot load proxy CA files into the privileged service; remove \
             tls_ca_file from the profile"
                .to_owned(),
        );
    }

    let mut credentials = Vec::with_capacity(chain.hops.len());
    for hop in &chain.hops {
        let Some(auth) = &hop.auth else {
            credentials.push(None);
            continue;
        };
        let secret = match auth {
            AuthRef::Env(name) => Zeroizing::new(
                std::env::var(name)
                    .map_err(|_| format!("environment variable '{name}' is not set"))?,
            ),
            AuthRef::Keyring(account) => Zeroizing::new(
                keyring_entry(account)?
                    .get_password()
                    .map_err(|error| format!("reading keyring entry '{account}': {error}"))?,
            ),
        };
        let (username, password) = secret.split_once(':').ok_or_else(|| {
            "stored proxy credentials must contain 'username:password'".to_owned()
        })?;
        Credentials::new(username, password)
            .map_err(|error| format!("invalid proxy credential: {error}"))?;
        credentials.push(Some(ProxyCredential {
            username: username.to_owned(),
            password: password.to_owned(),
        }));
    }

    let config_text = Zeroizing::new(
        toml::to_string(&config)
            .map_err(|error| format!("serializing the session profile: {error}"))?,
    );
    let profile = SessionProfile {
        config: config_text.to_string(),
        chain_id: Some(chain_id),
        credentials,
    };
    send(Request::ConnectProfile { profile }).await
}

#[tauri::command]
async fn disconnect() -> Result<(), String> {
    send(Request::Disconnect).await
}

#[tauri::command]
async fn disable_protection() -> Result<(), String> {
    send(Request::DisableProtection).await
}

async fn send(request: Request) -> Result<(), String> {
    match Client::service()
        .request(request)
        .await
        .map_err(|error| format!("contacting the PClient service: {error:#}"))?
    {
        Response::Accepted => Ok(()),
        Response::Error { message, .. } => Err(message),
        _ => Err("the service returned an unexpected reply".to_owned()),
    }
}

fn load_config(path: &str) -> Result<Config, String> {
    Config::load(path).map_err(|error| format!("loading '{path}': {error}"))
}

fn keyring_entry(account: &str) -> Result<keyring::Entry, String> {
    keyring::Entry::new(KEYRING_SERVICE, account)
        .map_err(|error| format!("opening the OS keyring: {error}"))
}

fn keyring_stored(account: &str) -> bool {
    keyring_entry(account)
        .and_then(|entry| {
            entry
                .get_password()
                .map_err(|error| format!("reading the OS keyring: {error}"))
        })
        .is_ok()
}

fn main() {
    tauri::Builder::default()
        .invoke_handler(tauri::generate_handler![
            default_config_path,
            get_status,
            load_profile,
            save_credential,
            clear_credential,
            connect,
            disconnect,
            disable_protection
        ])
        .run(tauri::generate_context!())
        .expect("error while running the PClient desktop app");
}
