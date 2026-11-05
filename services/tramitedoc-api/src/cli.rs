//! Command line, same commands as 1.x: `serve | migrate | create-key --name N [--check-domains] [--expires-at ISO] | list-keys`.

pub const USAGE: &str = "Uso: tramitedoc-api [serve | migrate | create-key --name NOMBRE [--check-domains] [--expires-at ISO8601] | list-keys | --version]";

#[derive(Debug, PartialEq, Eq)]
pub enum Command {
    Serve,
    Migrate,
    CreateKey {
        name: String,
        check_domains: bool,
        expires_at: Option<String>,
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
            let mut it = args[1..].iter();
            while let Some(a) = it.next() {
                match a.as_str() {
                    "--name" => name = it.next().cloned(),
                    "--check-domains" => check_domains = true,
                    "--expires-at" => expires_at = it.next().cloned(),
                    other => return Err(format!("argumento desconocido: {other}")),
                }
            }
            let name = name
                .filter(|n| !n.trim().is_empty())
                .ok_or("create-key requiere --name")?;
            Ok(Command::CreateKey {
                name,
                check_domains,
                expires_at,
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
                expires_at: None
            }
        );
        assert!(parse(&args("create-key")).is_err());
        assert!(parse(&args("otro")).is_err());
    }
}
