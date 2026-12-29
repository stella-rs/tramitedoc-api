//! The entity's users (DNI and name): its SGD pushes the whole list, the console and the certificates read it.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use api_domain::{ApiKey, NewTenantUser, ServerCertificate, TenantUser};
use td_domain::{DomainError, Result};
use tracing::{info, warn};

use crate::ServerUseCases;

/// Users of one entity.
pub const MAX_SGD_USERS: usize = 20_000;
const MAX_DNI_CHARS: usize = 20;
const MAX_NAME_CHARS: usize = 200;

/// A user as the SGD sends it.
#[derive(Debug, Clone)]
pub struct SgdUserInput {
    pub dni: String,
    pub full_name: String,
}

/// Names of certificate holders by (entity id, DNI).
#[derive(Debug, Default)]
pub struct CertificateHolders(HashMap<(String, String), String>);

impl CertificateHolders {
    /// The SGD user with the certificate's DNI, in its entity.
    pub fn of(&self, cert: &ServerCertificate) -> Option<&str> {
        let tenant = cert.tenant_id.clone()?;
        self.0.get(&(tenant, cert.dni.clone())).map(String::as_str)
    }
}

/// Trims, collapses the spaces of the names and rejects bad or repeated DNIs. An empty list is refused:
/// it would erase everyone, and an SGD always has at least the user who configured it.
fn clean_users(users: Vec<SgdUserInput>) -> Result<Vec<NewTenantUser>> {
    if users.is_empty() {
        return Err(DomainError::invalid("users no puede estar vacío"));
    }
    if users.len() > MAX_SGD_USERS {
        return Err(DomainError::invalid(format!(
            "users: hasta {MAX_SGD_USERS} usuarios"
        )));
    }
    let mut out = BTreeMap::new();
    for (i, u) in users.into_iter().enumerate() {
        let dni = u.dni.trim().to_string();
        let full_name = u.full_name.split_whitespace().collect::<Vec<_>>().join(" ");
        // The position, never the DNI: the message ends up in logs.
        if dni.is_empty()
            || dni.len() > MAX_DNI_CHARS
            || !dni.bytes().all(|c| c.is_ascii_alphanumeric())
        {
            return Err(DomainError::invalid(format!(
                "users[{i}].dni: de 1 a {MAX_DNI_CHARS} letras o números"
            )));
        }
        if full_name.is_empty() || full_name.chars().count() > MAX_NAME_CHARS {
            return Err(DomainError::invalid(format!(
                "users[{i}].full_name: de 1 a {MAX_NAME_CHARS} caracteres"
            )));
        }
        if out.insert(dni, full_name).is_some() {
            return Err(DomainError::invalid(format!(
                "users[{i}].dni está repetido"
            )));
        }
    }
    Ok(out
        .into_iter()
        .map(|(dni, full_name)| NewTenantUser { dni, full_name })
        .collect())
}

impl ServerUseCases {
    /// Replaces the users of the key's entity; returns (total, changed rows).
    pub async fn sgd_replace_users(
        &self,
        key: &ApiKey,
        users: Vec<SgdUserInput>,
    ) -> Result<(usize, u64)> {
        let tenant = self.sgd_tenant(key).await?;
        let users = clean_users(users)?;
        let total = users.len();
        let changed = self.tenant_users.replace(&tenant.id, users).await?;
        if changed > 0 {
            info!(
                "Usuarios del SGD actualizados por el sistema {} (entidad {}: {total} usuarios, {changed} cambios)",
                key.id, tenant.id
            );
        }
        Ok((total, changed))
    }

    /// Console: the entity's users, by name.
    pub async fn tenant_users(&self, tenant_ref: &str) -> Result<Vec<TenantUser>> {
        let tenant = self.get_tenant(tenant_ref).await?;
        self.tenant_users.list(&tenant.id).await
    }

    /// Who each certificate belongs to. The name is only informative: a failed read leaves it out.
    pub async fn certificate_holders(&self, certs: &[ServerCertificate]) -> CertificateHolders {
        let tenants: BTreeSet<&str> = certs
            .iter()
            .filter(|c| !c.dni.is_empty())
            .filter_map(|c| c.tenant_id.as_deref())
            .collect();
        let mut holders = HashMap::new();
        for tenant in tenants {
            match self.tenant_users.list(tenant).await {
                Ok(users) => holders.extend(
                    users
                        .into_iter()
                        .map(|u| ((u.tenant_id, u.dni), u.full_name)),
                ),
                Err(e) => warn!("No se pudieron leer los usuarios de la entidad {tenant}: {e}"),
            }
        }
        CertificateHolders(holders)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn user(dni: &str, name: &str) -> SgdUserInput {
        SgdUserInput {
            dni: dni.into(),
            full_name: name.into(),
        }
    }

    #[test]
    fn cleans_and_sorts() {
        let out = clean_users(vec![
            user(" 22222222 ", "QUISPE  ROJAS   LUIS "),
            user("11111111", "PEREZ ANA"),
        ])
        .unwrap();
        assert_eq!(out[0].dni, "11111111");
        assert_eq!(out[1].full_name, "QUISPE ROJAS LUIS");
    }

    #[test]
    fn rejects_bad_lists_without_echoing_the_dni() {
        for bad in [
            vec![],
            vec![user("", "ANA")],
            vec![user("1234 5678", "ANA")],
            vec![user("12345678", " ")],
            vec![user("12345678", "ANA"), user("12345678", "LUIS")],
        ] {
            let e = clean_users(bad).unwrap_err().to_string();
            assert!(!e.contains("5678"), "{e}");
        }
    }
}
