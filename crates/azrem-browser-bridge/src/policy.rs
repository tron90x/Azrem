use crate::{read_private_json, valid_profile_id, write_private_json, Client, Error, Result};
use serde::{Deserialize, Serialize};
use std::path::Path;
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Grant {
    pub client: Client,
    pub profile_id: String,
    pub read_catalog: bool,
}
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    pub kind: String,
    pub version: u32,
    pub revision: u64,
    pub grants: Vec<Grant>,
}
impl Default for Policy {
    fn default() -> Self {
        Self {
            kind: "azrem-browser-bridge".into(),
            version: 1,
            revision: 0,
            grants: vec![],
        }
    }
}
impl Policy {
    pub fn load(path: &Path) -> Result<Self> {
        match path.symlink_metadata() {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(e.into()),
            Ok(_) => {
                let p: Self = read_private_json(path, 32 * 1024)?;
                p.validate()?;
                Ok(p)
            }
        }
    }
    pub fn validate(&self) -> Result<()> {
        if self.kind != "azrem-browser-bridge" || self.version != 1 || self.grants.len() > 64 {
            return Err(Error::Configuration);
        }
        let mut seen = std::collections::BTreeSet::new();
        for g in &self.grants {
            g.client.validate()?;
            if !valid_profile_id(&g.profile_id)
                || !g.read_catalog
                || !seen.insert(serde_json::to_string(&(&g.client, &g.profile_id))?)
            {
                return Err(Error::Configuration);
            }
        }
        Ok(())
    }
    pub fn permits_client(&self, client: &Client) -> bool {
        self.grants
            .iter()
            .any(|g| &g.client == client && g.read_catalog)
    }
    pub fn permits(&self, client: &Client, profile: &str) -> bool {
        self.grants
            .iter()
            .any(|g| &g.client == client && g.profile_id == profile && g.read_catalog)
    }
    pub fn replace_profile(
        &mut self,
        profile: &str,
        clients: Vec<Client>,
        expected: u64,
    ) -> Result<()> {
        if self.revision != expected {
            return Err(Error::Revision);
        }
        if !valid_profile_id(profile) || clients.len() > 16 {
            return Err(Error::Configuration);
        }
        let mut next = self.clone();
        next.grants.retain(|g| g.profile_id != profile);
        for client in clients {
            client.validate()?;
            next.grants.push(Grant {
                client,
                profile_id: profile.into(),
                read_catalog: true,
            });
        }
        next.validate()?;
        next.revision = next.revision.checked_add(1).ok_or(Error::Configuration)?;
        *self = next;
        Ok(())
    }
    pub fn revoke_all(&mut self, expected: u64) -> Result<()> {
        if self.revision != expected {
            return Err(Error::Revision);
        }
        self.grants.clear();
        self.revision = self.revision.checked_add(1).ok_or(Error::Configuration)?;
        Ok(())
    }
    pub fn save(&self, path: &Path) -> Result<()> {
        self.validate()?;
        write_private_json(path, self, 32 * 1024)
    }
}
