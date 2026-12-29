//! Profiles and their settings, kept in one private file.

use crate::crypto::{generate_private_key, public_key, Key};
use crate::routes::Selection;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use tonic::Status;
use x25519_dalek::StaticSecret;

pub const DEFAULT_MANAGEMENT_URL: &str = "https://api.netbird.io:443";
const DEFAULT_ID: &str = "default";
const FILE_NAME: &str = "nb-rs.json";
const MAX_NAME_LEN: usize = 128;

#[derive(Clone, Serialize, Deserialize)]
pub struct Profile {
    pub id: String,
    pub name: String,
    private_key: String,
    pub management_url: String,
    #[serde(default)]
    pub preshared_key: Option<String>,
    #[serde(default)]
    pub hostname: String,
    #[serde(default)]
    pub disable_auto_connect: bool,
    #[serde(default)]
    pub disable_client_routes: bool,
    #[serde(default)]
    pub block_inbound: bool,
    #[serde(default)]
    pub force_relay: bool,
    #[serde(default)]
    pub mtu: Option<u16>,
    /// Whether Management has accepted this device, so connecting at startup makes sense.
    #[serde(default)]
    pub registered: bool,
    #[serde(default)]
    pub selection: Selection,
}

impl Profile {
    pub fn new(id: String, name: String) -> Self {
        Self {
            id,
            name,
            private_key: generate_private_key().to_string(),
            management_url: DEFAULT_MANAGEMENT_URL.into(),
            preshared_key: None,
            hostname: String::new(),
            disable_auto_connect: false,
            disable_client_routes: false,
            block_inbound: false,
            force_relay: false,
            mtu: None,
            registered: false,
            selection: Selection::default(),
        }
    }

    pub fn secret(&self) -> StaticSecret {
        // Checked when the file is loaded.
        StaticSecret::from(Key::parse(&self.private_key).expect("valid private key").0)
    }

    pub fn public_key(&self) -> Key {
        public_key(&self.secret())
    }

    pub fn preshared(&self) -> Option<[u8; 32]> {
        let key = self.preshared_key.as_deref()?;
        Some(Key::parse(key).expect("valid pre-shared key").0)
    }
}

#[derive(Clone, Serialize, Deserialize)]
struct State {
    active: String,
    profiles: Vec<Profile>,
}

pub struct Store {
    path: PathBuf,
    state: State,
}

pub fn create_directory(directory: &Path) -> Result<(), String> {
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(directory)
        .map_err(|e| format!("create {}: {e}", directory.display()))
}

impl Store {
    pub fn open(directory: &Path) -> Result<Self, String> {
        create_directory(directory)?;
        let path = directory.join(FILE_NAME);
        let state = match std::fs::read(&path) {
            // Never replace a damaged file: it holds the identity of this device.
            Ok(data) => parse(&data).map_err(|e| format!("read {}: {e}", path.display()))?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let store = Self {
                    path,
                    state: State {
                        active: DEFAULT_ID.into(),
                        profiles: vec![Profile::new(DEFAULT_ID.into(), DEFAULT_ID.into())],
                    },
                };
                store
                    .save(&store.state)
                    .map_err(|e| e.message().to_string())?;
                return Ok(store);
            }
            Err(e) => return Err(format!("read {}: {e}", path.display())),
        };
        Ok(Self { path, state })
    }

    fn save(&self, state: &State) -> Result<(), Status> {
        let write = || -> std::io::Result<()> {
            let temporary = self.path.with_extension("tmp");
            let _ = std::fs::remove_file(&temporary);
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&temporary)?;
            file.write_all(&serde_json::to_vec_pretty(state)?)?;
            file.sync_all()?;
            std::fs::rename(&temporary, &self.path)
        };
        write().map_err(|e| Status::internal(format!("save the settings: {e}")))
    }

    /// Applies a change only if it could be stored.
    fn commit<T>(&mut self, change: impl FnOnce(&mut State) -> T) -> Result<T, Status> {
        let mut state = self.state.clone();
        let result = change(&mut state);
        self.save(&state)?;
        self.state = state;
        Ok(result)
    }

    pub fn profiles(&self) -> &[Profile] {
        &self.state.profiles
    }

    pub fn active(&self) -> &Profile {
        self.get(&self.state.active)
            .expect("the active profile exists")
    }

    pub fn get(&self, id: &str) -> Option<&Profile> {
        self.state.profiles.iter().find(|p| p.id == id)
    }

    /// Finds a profile by ID, unique ID prefix or unique name.
    pub fn resolve(&self, handle: &str) -> Result<&Profile, Status> {
        if let Some(profile) = self.get(handle) {
            return Ok(profile);
        }
        let matching = |test: &dyn Fn(&Profile) -> bool| -> Vec<&Profile> {
            self.state.profiles.iter().filter(|p| test(p)).collect()
        };
        let mut found = matching(&|p| p.name == handle);
        if found.is_empty() && !handle.is_empty() {
            found = matching(&|p| p.id.starts_with(handle));
        }
        match found[..] {
            [] => Err(Status::not_found(format!("profile {handle:?} not found"))),
            [profile] => Ok(profile),
            _ => {
                let ids: Vec<&str> = found.iter().map(|p| p.id.as_str()).collect();
                Err(Status::invalid_argument(format!(
                    "profile {handle:?} is ambiguous, it matches: {}",
                    ids.join(", ")
                )))
            }
        }
    }

    pub fn update<T>(
        &mut self,
        id: &str,
        change: impl FnOnce(&mut Profile) -> T,
    ) -> Result<T, Status> {
        if self.get(id).is_none() {
            return Err(Status::not_found("the profile no longer exists"));
        }
        self.commit(|state| {
            let profile = state.profiles.iter_mut().find(|p| p.id == id);
            change(profile.expect("checked above"))
        })
    }

    pub fn activate(&mut self, id: &str) -> Result<(), Status> {
        if self.state.active == id {
            return Ok(());
        }
        self.commit(|state| state.active = id.to_string())
    }

    pub fn add(&mut self, name: &str) -> Result<String, Status> {
        let name = valid_name(name)?;
        let mut id = [0u8; 16];
        rand::rngs::OsRng.fill_bytes(&mut id);
        let id: String = id.iter().map(|b| format!("{b:02x}")).collect();
        self.commit(|state| state.profiles.push(Profile::new(id.clone(), name)))?;
        Ok(id)
    }

    /// Returns the previous name.
    pub fn rename(&mut self, id: &str, name: &str) -> Result<String, Status> {
        let name = valid_name(name)?;
        self.update(id, |profile| std::mem::replace(&mut profile.name, name))
    }

    pub fn remove(&mut self, id: &str) -> Result<(), Status> {
        if id == DEFAULT_ID {
            return Err(Status::failed_precondition(
                "the default profile cannot be removed",
            ));
        }
        if id == self.state.active {
            return Err(Status::failed_precondition(
                "the active profile cannot be removed, select another one first",
            ));
        }
        self.commit(|state| state.profiles.retain(|p| p.id != id))
    }
}

fn parse(data: &[u8]) -> Result<State, String> {
    let state: State = serde_json::from_slice(data).map_err(|e| e.to_string())?;
    if !state.profiles.iter().any(|p| p.id == state.active) {
        return Err("the active profile is missing".into());
    }
    for profile in &state.profiles {
        let preshared = profile.preshared_key.as_deref();
        if Key::parse(&profile.private_key).is_none()
            || preshared.is_some_and(|key| Key::parse(key).is_none())
        {
            return Err(format!("a key of profile {} is not valid", profile.id));
        }
    }
    Ok(state)
}

fn valid_name(name: &str) -> Result<String, Status> {
    let name = name.trim();
    if name.is_empty() || name.len() > MAX_NAME_LEN || name.chars().any(char::is_control) {
        return Err(Status::invalid_argument("the profile name is not valid"));
    }
    Ok(name.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    struct Directory(PathBuf);

    impl Directory {
        fn new() -> Self {
            Self(std::env::temp_dir().join(format!("nb-rs-{:x}", rand::random::<u64>())))
        }
    }

    impl Drop for Directory {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn settings_survive_a_restart_in_a_private_file() {
        let dir = Directory::new();
        let mut store = Store::open(&dir.0).unwrap();
        let key = store.active().public_key();
        store.update(DEFAULT_ID, |p| p.registered = true).unwrap();
        let store = Store::open(&dir.0).unwrap();
        assert!(store.active().registered && store.active().public_key() == key);
        let mode = |path: &Path| path.metadata().unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&dir.0.join(FILE_NAME)), 0o600);
        assert_eq!(mode(&dir.0), 0o700);
    }

    #[test]
    fn a_damaged_file_is_reported_and_kept() {
        let dir = Directory::new();
        Store::open(&dir.0).unwrap();
        let path = dir.0.join(FILE_NAME);
        std::fs::write(&path, "{").unwrap();
        assert!(Store::open(&dir.0).is_err());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "{");
    }

    #[test]
    fn profiles_resolve_by_id_prefix_and_name() {
        let dir = Directory::new();
        let mut store = Store::open(&dir.0).unwrap();
        let first = store.add("work").unwrap();
        assert_eq!(store.resolve("work").unwrap().id, first);
        assert_eq!(store.resolve(&first[..10]).unwrap().id, first);
        store.add("work").unwrap();
        let error = store.resolve("work").err().unwrap();
        assert_eq!(error.code(), tonic::Code::InvalidArgument);
        assert!(error.message().contains("ambiguous") && error.message().contains(&first));
        let error = store.resolve("nope").err().unwrap();
        assert_eq!(error.code(), tonic::Code::NotFound);
        assert!(store.resolve("").is_err());
    }

    #[test]
    fn the_profile_in_use_and_the_default_stay() {
        let dir = Directory::new();
        let mut store = Store::open(&dir.0).unwrap();
        let id = store.add("work").unwrap();
        store.activate(&id).unwrap();
        assert!(store.remove(&id).is_err());
        assert!(store.remove(DEFAULT_ID).is_err());
        store.activate(DEFAULT_ID).unwrap();
        store.remove(&id).unwrap();
        assert_eq!(store.profiles().len(), 1);
        assert!(store.add("bad\nname").is_err());
    }
}
