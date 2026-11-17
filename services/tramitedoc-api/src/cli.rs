//! Command line, same commands as 1.x: `serve | migrate | create-key --name N [--check-domains] [--require-signer] [--expires-at ISO] [--tenant UUID|SLUG] | list-keys`.

pub const USAGE: &str = "Uso: tramitedoc-api [serve | migrate | create-key --name NOMBRE [--check-domains] [--require-signer] [--expires-at ISO8601] [--tenant UUID|SLUG] | list-keys | --version]";

#[derive(Debug, PartialEq, Eq)]
pub enum Command {
    Serve,
    Migrate,
    CreateKey {
        name: String,
        check_domains: bool,
        require_signer: bool,
        expires_at: Option<String>,
        /// Entity the system belongs to.
        tenant: Option<String>,
    },
    ListKeys,
    Version,
    Help,
}

pub fn parse(args: &[String]) -> Result<Command, String> {
    match args.first().map(String::as_str) {
        None | Some("serve" | "api") => Ok(Command::Serve),
        Some("--version" | "-V") => Ok(Command::Version),
        Some("--help" | "-h") => Ok(Command::Help),
        Some("migrate") => Ok(Command::Migrate),
        Some("list-keys") => Ok(Command::ListKeys),
        Some("create-key") => {
            let (mut name, mut check_domains, mut expires_at) = (None, false, None);
            let mut require_signer = false;
            let mut tenant = None;
            let mut it = args[1..].iter();
            while let Some(a) = it.next() {
                match a.as_str() {
                    "--name" => name = it.next().cloned(),
                    "--check-domains" => check_domains = true,
                    "--require-signer" => require_signer = true,
                    "--expires-at" => expires_at = it.next().cloned(),
                    "--tenant" => tenant = it.next().cloned(),
                    other => return Err(format!("argumento desconocido: {other}")),
                }
            }
            let name = name
                .filter(|n| !n.trim().is_empty())
                .ok_or("create-key requiere --name")?;
            Ok(Command::CreateKey {
                name,
                check_domains,
                require_signer,
                expires_at,
                tenant,
            })
        }
        Some(other) => Err(format!("comando desconocido: {other}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(s: &str) -> Vec<String> {
        s.split_whitespace().map(String::from).collect()
    }

    #[test]
    fn commands() {
        assert_eq!(parse(&[]).unwrap(), Command::Serve);
        assert_eq!(parse(&args("list-keys")).unwrap(), Command::ListKeys);
        assert_eq!(
            parse(&args("create-key --name sgd --check-domains")).unwrap(),
            Command::CreateKey {
                name: "sgd".into(),
                check_domains: true,
                require_signer: false,
                expires_at: None,
                tenant: None,
            }
        );
        assert!(parse(&args("create-key")).is_err());
        assert!(parse(&args("otro")).is_err());
    }
}
