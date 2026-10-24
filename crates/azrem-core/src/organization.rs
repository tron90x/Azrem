use crate::{openpgp::Key, Error, Result};
use rand::{rngs::OsRng, RngCore};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::OpenOptions,
    io::Write,
    path::Path,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyMode {
    Openpgp,
    Pq,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Member {
    Key { fingerprint: String },
    Group { id: String },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Group {
    pub id: String,
    pub name: String,
    pub email: String,
    pub comment: String,
    pub members: Vec<Member>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Category {
    pub id: String,
    pub mode: KeyMode,
    pub name: String,
    pub color: String,
    pub fingerprints: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Organization {
    pub kind: String,
    pub version: u32,
    pub revision: u64,
    pub groups: Vec<Group>,
    pub categories: Vec<Category>,
}

impl Default for Organization {
    fn default() -> Self {
        Self {
            kind: "azrem-organization".into(),
            version: 1,
            revision: 0,
            groups: Vec::new(),
            categories: Vec::new(),
        }
    }
}

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum OrganizationAction {
    PutGroup {
        id: Option<String>,
        name: String,
        email: String,
        comment: String,
        members: Vec<Member>,
    },
    DeleteGroup {
        id: String,
    },
    PutCategory {
        id: Option<String>,
        mode: KeyMode,
        name: String,
        color: String,
        fingerprints: Vec<String>,
    },
    DeleteCategory {
        id: String,
    },
    MoveCategory {
        id: String,
        delta: i8,
    },
}

#[derive(Debug, Clone, Serialize)]
pub struct GroupProblem {
    pub code: String,
    pub reference: String,
}
#[derive(Debug, Clone, Serialize)]
pub struct GroupState {
    pub id: String,
    pub enabled: bool,
    pub fingerprints: Vec<String>,
    pub problems: Vec<GroupProblem>,
}

fn invalid(text: &str) -> Error {
    Error::Invalid(text.into())
}
fn valid_id(id: &str) -> bool {
    id.len() == 32 && id.bytes().all(|b| b.is_ascii_hexdigit())
}
fn name(text: &str, max: usize) -> Result<()> {
    if text.trim().is_empty() || text.chars().count() > max || text.chars().any(char::is_control) {
        Err(invalid("invalid metadata name"))
    } else {
        Ok(())
    }
}
fn fingerprint(mode: KeyMode, value: &str) -> Result<String> {
    let valid = match mode {
        KeyMode::Openpgp => [40, 64].contains(&value.len()),
        KeyMode::Pq => value.len() == 64,
    };
    if !valid || !value.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(invalid("invalid metadata fingerprint"));
    }
    Ok(match mode {
        KeyMode::Openpgp => value.to_ascii_uppercase(),
        KeyMode::Pq => value.to_ascii_lowercase(),
    })
}
fn random_id() -> String {
    let mut bytes = [0; 16];
    OsRng.fill_bytes(&mut bytes);
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

impl Organization {
    pub fn validate(&self) -> Result<()> {
        if self.kind != "azrem-organization" || self.version != 1 {
            return Err(invalid(
                "unsupported organization format; existing data preserved",
            ));
        }
        if self.groups.len() > 128 || self.categories.len() > 128 {
            return Err(invalid("too many groups or categories"));
        }
        let mut ids = BTreeSet::new();
        let mut names = BTreeSet::new();
        for group in &self.groups {
            if !valid_id(&group.id) || !ids.insert(group.id.clone()) {
                return Err(invalid("invalid or duplicate metadata ID"));
            }
            name(&group.name, 100)?;
            if !names.insert(group.name.trim().to_lowercase()) {
                return Err(invalid("duplicate group name"));
            }
            if group.email.len() > 254
                || group.comment.chars().count() > 300
                || [&group.email, &group.comment]
                    .iter()
                    .any(|s| s.chars().any(char::is_control))
            {
                return Err(invalid("invalid group description"));
            }
            if group.members.is_empty() || group.members.len() > 256 {
                return Err(invalid("a group needs between 1 and 256 members"));
            }
            for member in &group.members {
                match member {
                    Member::Key { fingerprint: fp } => {
                        fingerprint(KeyMode::Openpgp, fp)?;
                    }
                    Member::Group { id } => {
                        if !valid_id(id) {
                            return Err(invalid("invalid nested group ID"));
                        }
                    }
                }
            }
        }
        let mut category_names = BTreeSet::new();
        for category in &self.categories {
            if !valid_id(&category.id) || !ids.insert(category.id.clone()) {
                return Err(invalid("invalid or duplicate metadata ID"));
            }
            name(&category.name, 100)?;
            if !category_names.insert((
                matches!(category.mode, KeyMode::Pq),
                category.name.trim().to_lowercase(),
            )) {
                return Err(invalid("duplicate category name in this mode"));
            }
            if category.color.len() != 7
                || !category.color.starts_with('#')
                || !category.color[1..].bytes().all(|b| b.is_ascii_hexdigit())
            {
                return Err(invalid("category color must be #RRGGBB"));
            }
            if category.fingerprints.len() > 1024 {
                return Err(invalid("too many category members"));
            }
            for fp in &category.fingerprints {
                fingerprint(category.mode, fp)?;
            }
        }
        let mut active = BTreeSet::new();
        let mut done = BTreeMap::new();
        for group in &self.groups {
            self.check_cycle(&group.id, &mut active, &mut done, 0)?;
        }
        Ok(())
    }

    fn check_cycle(
        &self,
        id: &str,
        active: &mut BTreeSet<String>,
        done: &mut BTreeMap<String, usize>,
        depth: usize,
    ) -> Result<usize> {
        if depth > 32 {
            return Err(invalid("nested groups exceed 32 levels"));
        }
        if active.contains(id) {
            return Err(invalid("cyclic group membership is not allowed"));
        }
        if let Some(height) = done.get(id) {
            if depth + height > 32 {
                return Err(invalid("nested groups exceed 32 levels"));
            }
            return Ok(*height);
        }
        let Some(group) = self.groups.iter().find(|g| g.id == id) else {
            return Ok(0);
        };
        active.insert(id.into());
        let mut height = 0;
        for member in &group.members {
            if let Member::Group { id } = member {
                height = height.max(self.check_cycle(id, active, done, depth + 1)? + 1);
            }
        }
        active.remove(id);
        done.insert(id.into(), height);
        Ok(height)
    }

    pub fn group_states(&self, keys: &[Key]) -> Vec<GroupState> {
        self.groups
            .iter()
            .map(|group| self.group_state(&group.id, keys))
            .collect()
    }

    pub fn group_state(&self, id: &str, keys: &[Key]) -> GroupState {
        if self
            .check_cycle(id, &mut BTreeSet::new(), &mut BTreeMap::new(), 0)
            .is_err()
        {
            return GroupState {
                id: id.into(),
                enabled: false,
                fingerprints: Vec::new(),
                problems: vec![GroupProblem {
                    code: "cycle".into(),
                    reference: id.into(),
                }],
            };
        }
        let known: BTreeMap<_, _> = keys
            .iter()
            .map(|k| (k.fingerprint.to_ascii_uppercase(), k.encrypt))
            .collect();
        let mut fingerprints = BTreeSet::new();
        let mut visited = BTreeSet::new();
        let mut problems = Vec::new();
        self.expand(id, &known, &mut visited, &mut fingerprints, &mut problems);
        GroupState {
            id: id.into(),
            enabled: problems.is_empty() && !fingerprints.is_empty(),
            fingerprints: fingerprints.into_iter().collect(),
            problems,
        }
    }

    fn expand(
        &self,
        id: &str,
        known: &BTreeMap<String, bool>,
        visited: &mut BTreeSet<String>,
        fingerprints: &mut BTreeSet<String>,
        problems: &mut Vec<GroupProblem>,
    ) {
        if !visited.insert(id.into()) {
            return;
        }
        let Some(group) = self.groups.iter().find(|g| g.id == id) else {
            problems.push(GroupProblem {
                code: "missing_group".into(),
                reference: id.into(),
            });
            return;
        };
        for member in &group.members {
            match member {
                Member::Group { id } => self.expand(id, known, visited, fingerprints, problems),
                Member::Key { fingerprint } => {
                    let fp = fingerprint.to_ascii_uppercase();
                    match known.get(&fp) {
                        Some(true) if fingerprints.len() < 1024 || fingerprints.contains(&fp) => {
                            fingerprints.insert(fp);
                        }
                        Some(true) => problems.push(GroupProblem {
                            code: "too_many_recipients".into(),
                            reference: fp,
                        }),
                        Some(false) => problems.push(GroupProblem {
                            code: "unusable_key".into(),
                            reference: fp,
                        }),
                        None => problems.push(GroupProblem {
                            code: "missing_key".into(),
                            reference: fp,
                        }),
                    }
                }
            }
        }
    }

    pub fn recipients(
        &self,
        direct: &[String],
        groups: &[String],
        keys: &[Key],
    ) -> Result<Vec<String>> {
        let mut result = BTreeSet::new();
        for value in direct {
            let fp = fingerprint(KeyMode::Openpgp, value)?;
            if !keys
                .iter()
                .any(|k| k.fingerprint.eq_ignore_ascii_case(&fp) && k.encrypt)
            {
                return Err(invalid("selected recipient is missing or unusable"));
            }
            result.insert(fp);
        }
        for id in groups {
            if !valid_id(id) {
                return Err(invalid("invalid recipient group ID"));
            }
            let state = self.group_state(id, keys);
            if !state.enabled {
                return Err(invalid(
                    "selected group is unavailable; no partial encryption was performed",
                ));
            }
            result.extend(state.fingerprints);
        }
        if result.is_empty() || result.len() > 1024 {
            return Err(invalid(
                "select between 1 and 1024 distinct encryption recipients",
            ));
        }
        Ok(result.into_iter().collect())
    }
}

pub fn load(path: &Path) -> Result<Organization> {
    if !path.exists() {
        return Ok(Organization::default());
    }
    if path.symlink_metadata()?.file_type().is_symlink() {
        return Err(invalid("organization file must not be a symlink"));
    }
    let bytes = crate::read_limited(path, 1024 * 1024)?;
    let data: Organization = serde_json::from_slice(&bytes)?;
    data.validate()?;
    Ok(data)
}

pub fn mutate(
    path: &Path,
    expected_revision: u64,
    action: OrganizationAction,
    keys: &[Key],
    pq_fingerprints: &[String],
) -> Result<Organization> {
    let lock_path = path.with_extension("lock");
    if lock_path.exists() && lock_path.symlink_metadata()?.file_type().is_symlink() {
        return Err(invalid("organization lock must not be a symlink"));
    }
    let mut options = OpenOptions::new();
    options.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let lock = options.open(lock_path)?;
    lock.lock()?;
    let mut data = load(path)?;
    if data.revision != expected_revision {
        return Err(invalid(
            "organization changed in another operation; reload before saving",
        ));
    }
    match action {
        OrganizationAction::PutGroup {
            id,
            name,
            email,
            comment,
            mut members,
        } => {
            let id = match id {
                Some(id) if data.groups.iter().any(|g| g.id == id) => id,
                Some(_) => return Err(invalid("group to update not found")),
                None => random_id(),
            };
            for member in &mut members {
                match member {
                    Member::Key { fingerprint: fp } => {
                        *fp = fingerprint(KeyMode::Openpgp, fp)?;
                        if !keys
                            .iter()
                            .any(|k| k.fingerprint.eq_ignore_ascii_case(fp) && k.encrypt)
                        {
                            return Err(invalid(
                                "only current usable encryption keys can be added to a group",
                            ));
                        }
                    }
                    Member::Group { id: nested } => {
                        if !data.groups.iter().any(|g| g.id == *nested) {
                            return Err(invalid("nested group not found"));
                        }
                    }
                }
            }
            let group = Group {
                id: id.clone(),
                name: name.trim().into(),
                email: email.trim().into(),
                comment: comment.trim().into(),
                members,
            };
            if let Some(old) = data.groups.iter_mut().find(|g| g.id == id) {
                *old = group;
            } else {
                data.groups.push(group);
            }
        }
        OrganizationAction::DeleteGroup { id } => {
            if !data.groups.iter().any(|g| g.id == id) {
                return Err(invalid("group not found"));
            }
            data.groups.retain(|g| g.id != id); // Parents retain the broken reference until explicitly repaired.
        }
        OrganizationAction::PutCategory {
            id,
            mode,
            name,
            color,
            fingerprints,
        } => {
            let id = match id {
                Some(id) if data.categories.iter().any(|c| c.id == id && c.mode == mode) => id,
                Some(_) => return Err(invalid("category to update not found in this mode")),
                None => random_id(),
            };
            let mut normalized = BTreeSet::new();
            for value in fingerprints {
                let fp = fingerprint(mode, &value)?;
                let found = match mode {
                    KeyMode::Openpgp => {
                        keys.iter().any(|k| k.fingerprint.eq_ignore_ascii_case(&fp))
                    }
                    KeyMode::Pq => pq_fingerprints.iter().any(|k| k.eq_ignore_ascii_case(&fp)),
                };
                if !found {
                    return Err(invalid("category member not found in this mode"));
                }
                normalized.insert(fp);
            }
            let category = Category {
                id: id.clone(),
                mode,
                name: name.trim().into(),
                color: color.to_ascii_uppercase(),
                fingerprints: normalized.into_iter().collect(),
            };
            if let Some(old) = data.categories.iter_mut().find(|c| c.id == id) {
                *old = category;
            } else {
                data.categories.push(category);
            }
        }
        OrganizationAction::DeleteCategory { id } => {
            if !data.categories.iter().any(|c| c.id == id) {
                return Err(invalid("category not found"));
            }
            data.categories.retain(|c| c.id != id);
        }
        OrganizationAction::MoveCategory { id, delta } => {
            if ![-1, 1].contains(&delta) {
                return Err(invalid("invalid category movement"));
            }
            let index = data
                .categories
                .iter()
                .position(|c| c.id == id)
                .ok_or_else(|| invalid("category not found"))?;
            let mode = data.categories[index].mode;
            let destination = if delta < 0 {
                (0..index).rev().find(|i| data.categories[*i].mode == mode)
            } else {
                (index + 1..data.categories.len()).find(|i| data.categories[*i].mode == mode)
            };
            if let Some(destination) = destination {
                data.categories.swap(index, destination);
            }
        }
    }
    data.validate()?;
    data.revision = data
        .revision
        .checked_add(1)
        .ok_or_else(|| invalid("organization revision overflow"))?;
    let bytes = serde_json::to_vec_pretty(&data)?;
    if bytes.len() > 1024 * 1024 {
        return Err(Error::TooLarge);
    }
    let parent = path
        .parent()
        .ok_or_else(|| invalid("organization parent directory"))?;
    let mut temporary = tempfile::NamedTempFile::new_in(parent)?;
    temporary.write_all(&bytes)?;
    temporary.as_file().sync_all()?;
    temporary
        .persist(path)
        .map_err(|error| Error::Io(error.error))?;
    #[cfg(unix)]
    std::fs::File::open(parent)?.sync_all()?;
    Ok(data)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nesting_limit_includes_previously_validated_subgraphs() {
        let mut data = Organization::default();
        for index in 0..34 {
            data.groups.push(Group {
                id: format!("{index:032x}"),
                name: format!("Group {index}"),
                email: String::new(),
                comment: String::new(),
                members: if index == 0 {
                    vec![Member::Key {
                        fingerprint: "A".repeat(40),
                    }]
                } else {
                    vec![Member::Group {
                        id: format!("{:032x}", index - 1),
                    }]
                },
            });
        }
        assert!(data.validate().is_err());
        assert!(
            !data
                .group_state(&format!("{:032x}", 33), &[key('A')])
                .enabled
        );
        data.groups.pop();
        data.validate().unwrap();
        assert!(
            data.group_state(&format!("{:032x}", 32), &[key('A')])
                .enabled
        );
    }

    fn key(value: char) -> Key {
        Key {
            fingerprint: value.to_string().repeat(40),
            label: value.to_string(),
            secret: false,
            encrypt: true,
            sign: false,
            parameters: Vec::new(),
            created_at: None,
            expires_at: None,
            revoked: false,
            expired: false,
            disabled: false,
            certify: false,
            owner_trust: "q".into(),
            validity: "q".into(),
            uids: vec![format!("{value}@example.invalid")],
            expiring_soon: false,
            missing_primary: false,
        }
    }
    fn group(id: Option<String>, name: &str, members: Vec<Member>) -> OrganizationAction {
        OrganizationAction::PutGroup {
            id,
            name: name.into(),
            email: String::new(),
            comment: String::new(),
            members,
        }
    }
    fn member(key: &Key) -> Member {
        Member::Key {
            fingerprint: key.fingerprint.clone(),
        }
    }

    #[test]
    fn nested_groups_persist_reject_cycles_and_stale_writes() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("organization.json");
        let keys = vec![key('A'), key('B')];
        let one = mutate(
            &path,
            0,
            group(None, "Team", vec![member(&keys[0])]),
            &keys,
            &[],
        )
        .unwrap();
        let child = one.groups[0].id.clone();
        let two = mutate(
            &path,
            1,
            group(
                None,
                "Everyone",
                vec![
                    Member::Group { id: child.clone() },
                    member(&keys[1]),
                    member(&keys[0]),
                ],
            ),
            &keys,
            &[],
        )
        .unwrap();
        let parent = two.groups[1].id.clone();
        assert_eq!(
            load(&path)
                .unwrap()
                .recipients(
                    &[keys[0].fingerprint.clone()],
                    std::slice::from_ref(&parent),
                    &keys
                )
                .unwrap()
                .len(),
            2
        );
        assert!(mutate(
            &path,
            2,
            group(
                Some(child.clone()),
                "Team",
                vec![Member::Group { id: parent.clone() }]
            ),
            &keys,
            &[]
        )
        .is_err());
        assert_eq!(load(&path).unwrap().revision, 2);
        assert!(mutate(
            &path,
            1,
            OrganizationAction::DeleteGroup { id: child.clone() },
            &keys,
            &[]
        )
        .is_err());
        let mut unavailable = keys.clone();
        unavailable[0].encrypt = false;
        assert!(!two.group_state(&parent, &unavailable).enabled);
        assert!(two
            .recipients(&[], std::slice::from_ref(&parent), &unavailable)
            .is_err());
        let three = mutate(
            &path,
            2,
            OrganizationAction::DeleteGroup { id: child },
            &keys,
            &[],
        )
        .unwrap();
        assert!(!three.group_state(&parent, &keys).enabled);
        assert!(three.recipients(&[], &[parent], &keys).is_err());
    }

    #[test]
    fn categories_are_mode_scoped_reordered_and_do_not_delete_keys() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("organization.json");
        let keys = vec![key('A')];
        let pq = vec!["b".repeat(64)];
        let make = |mode, label: &str, members| OrganizationAction::PutCategory {
            id: None,
            mode,
            name: label.into(),
            color: "#44aa99".into(),
            fingerprints: members,
        };
        let one = mutate(
            &path,
            0,
            make(
                KeyMode::Openpgp,
                "Work",
                vec![keys[0].fingerprint.to_ascii_lowercase()],
            ),
            &keys,
            &pq,
        )
        .unwrap();
        assert_eq!(one.categories[0].fingerprints[0], keys[0].fingerprint);
        let two = mutate(&path, 1, make(KeyMode::Pq, "Work", pq.clone()), &keys, &pq).unwrap();
        let three = mutate(
            &path,
            2,
            make(KeyMode::Openpgp, "Personal", vec![]),
            &keys,
            &pq,
        )
        .unwrap();
        let id = three.categories[2].id.clone();
        let four = mutate(
            &path,
            3,
            OrganizationAction::MoveCategory {
                id: id.clone(),
                delta: -1,
            },
            &keys,
            &pq,
        )
        .unwrap();
        assert_eq!(four.categories[0].id, id);
        assert!(mutate(
            &path,
            4,
            make(KeyMode::Pq, "Wrong", vec![keys[0].fingerprint.clone()]),
            &keys,
            &pq
        )
        .is_err());
        mutate(
            &path,
            4,
            OrganizationAction::DeleteCategory {
                id: two.categories[1].id.clone(),
            },
            &keys,
            &pq,
        )
        .unwrap();
        assert_eq!(keys.len(), 1);
        assert_eq!(load(&path).unwrap().categories.len(), 2);
    }

    #[test]
    fn unsupported_or_corrupt_metadata_is_never_overwritten() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("organization.json");
        let bytes = b"{\"kind\":\"some-user-data\",\"version\":99}";
        std::fs::write(&path, bytes).unwrap();
        assert!(load(&path).is_err());
        assert!(mutate(
            &path,
            0,
            group(None, "Team", vec![member(&key('A'))]),
            &[key('A')],
            &[]
        )
        .is_err());
        assert_eq!(std::fs::read(&path).unwrap(), bytes);
    }
}
