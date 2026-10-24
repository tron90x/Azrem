use super::Gpg;
use crate::{Error, Result};
use std::collections::BTreeSet;
use zeroize::Zeroizing;

impl Gpg {
    pub fn validate_backup_public(&self, data: &[u8], fingerprint: &str) -> Result<()> {
        super::validate_fingerprint(fingerprint)?;
        let output = self.execute(
            &[
                "--with-colons",
                "--import-options",
                "show-only",
                "--dry-run",
                "--import",
            ],
            data,
            None,
        )?;
        if !output.success {
            return Err(Error::Gpg(output.diagnostics));
        }
        let listing = String::from_utf8_lossy(&output.data);
        if listing
            .lines()
            .any(|line| line.starts_with("sec:") || line.starts_with("ssb:"))
        {
            return Err(Error::Invalid(
                "private material in the public backup section".into(),
            ));
        }
        let certificates = super::details::parse(&listing, "", 0);
        if certificates.len() != 1 || certificates[0].primary.fingerprint != fingerprint {
            return Err(Error::Invalid("backup public fingerprint mismatch".into()));
        }
        Ok(())
    }
    pub fn backup_certificate(
        &self,
        fingerprint: &str,
        private: bool,
        password: Option<&str>,
    ) -> Result<Zeroizing<Vec<u8>>> {
        super::validate_fingerprint(fingerprint)?;
        let filter = if private {
            self.private_export_filter(fingerprint)?
        } else {
            None
        };
        let mut args = vec!["--export-options", "export-local-sigs"];
        if let Some(filter) = filter.as_deref() {
            args.extend(["--export-filter", filter]);
        }
        args.extend([
            if private {
                "--export-secret-keys"
            } else {
                "--export"
            },
            fingerprint,
        ]);
        let result = self.execute(&args, &[], password)?;
        if !result.success || result.data.is_empty() {
            return Err(Error::Gpg(result.diagnostics));
        }
        if result.data.len() > crate::MAX_DOCUMENT {
            return Err(Error::TooLarge);
        }
        Ok(result.data)
    }
    pub fn restore_certificate(&self, data: &[u8], password: Option<&str>) -> Result<()> {
        let result = self.execute(
            &["--import-options", "import-local-sigs", "--import"],
            data,
            password,
        )?;
        if !result.success {
            return Err(Error::Gpg(result.diagnostics));
        }
        // The caller verifies the complete resulting fingerprint set in an isolated staging home.
        Ok(())
    }
    pub fn backup_owner_trust(&self, known: &BTreeSet<String>) -> Result<String> {
        let result = self.run(&["--export-ownertrust"], &[])?;
        let text = String::from_utf8_lossy(&result.0);
        Ok(text
            .lines()
            .filter(|line| line.split(':').next().is_some_and(|fp| known.contains(fp)))
            .map(|line| format!("{line}\n"))
            .collect())
    }
    pub fn validate_backup_owner_trust(text: &str, known: &BTreeSet<String>) -> Result<()> {
        if text.len() > 128 * 1024 || text.lines().count() > 1024 {
            return Err(Error::TooLarge);
        }
        let mut seen = BTreeSet::new();
        for line in text.lines() {
            let mut fields = line.split(':');
            let fingerprint = fields.next().unwrap_or("");
            let trust = fields.next().unwrap_or("");
            if !known.contains(fingerprint)
                || fields.next() != Some("")
                || fields.next().is_some()
                || !seen.insert(fingerprint)
            {
                return Err(Error::Invalid("invalid backup owner trust record".into()));
            }
            let value: u8 = trust
                .parse()
                .map_err(|_| Error::Invalid("invalid owner trust value".into()))?;
            if !(1..=6).contains(&(value & 0x7f)) {
                return Err(Error::Invalid("invalid owner trust value".into()));
            }
        }
        Ok(())
    }
    pub fn restore_owner_trust(&self, text: &str, known: &BTreeSet<String>) -> Result<()> {
        Self::validate_backup_owner_trust(text, known)?;
        if !text.is_empty() {
            self.run(&["--import-ownertrust"], text.as_bytes())?;
        }
        self.run(&["--check-trustdb"], &[])?;
        Ok(())
    }
    pub fn validate_backup_revocation(data: &[u8], fingerprint: &str) -> Result<()> {
        super::packets::validate_revocation(data, fingerprint).map(|_| ())
    }
}
