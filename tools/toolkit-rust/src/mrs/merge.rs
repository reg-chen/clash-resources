//! Deterministic category-scoped unions and staged external conversion.
//! This module never publishes to the live output directory.
use anyhow::{ensure, Context, Result};
use std::{collections::HashSet, fs, io::{BufWriter, Write}, path::{Path, PathBuf}, process::Command};
use crate::logging::Sink;
use super::ip::Network;

pub const CATEGORIES: [&str; 3] = ["security", "privacy", "ads"];
pub const OUTPUTS: [&str; 4] = [
    "rules/security/mrs/combined.mrs",
    "rules/privacy/mrs/combined.mrs",
    "rules/ads/mrs/combined.mrs",
    "rules/security/mrs/combined-ip.mrs",
];

#[derive(Default)]
pub struct Groups {
    domains: [HashSet<String>; 3],
    ips: HashSet<Network>,
}
impl Groups {
    pub fn add_domains(&mut self, source: &str, rules: HashSet<String>) -> Result<()> {
        let category = source.split('-').next().unwrap_or("");
        let index = CATEGORIES.iter().position(|c| *c == category).context("Unknown MRS category")?;
        // Move unique strings rather than clone entire source sets.
        self.domains[index].extend(rules);
        Ok(())
    }
    pub fn add_ips(&mut self, rules: HashSet<Network>) { self.ips.extend(rules); }

    pub fn domains(&self, category: &str) -> Option<&HashSet<String>> {
        CATEGORIES.iter().position(|c| *c == category).map(|i| &self.domains[i])
    }

    fn validate(&self) -> Result<()> {
        for (category, values) in CATEGORIES.iter().zip(&self.domains) {
            ensure!(!values.is_empty(), "Empty category: {category}");
        }
        ensure!(!self.ips.is_empty(), "Empty combined security IP rules");
        Ok(())
    }
}

pub trait Converter {
    fn convert(&self, behavior: &str, source: &Path, target: &Path, sink: &mut dyn Sink) -> Result<()>;
    fn decode(&self, _behavior:&str, _source:&Path, _target:&Path, _sink:&mut dyn Sink)->Result<()> {
        anyhow::bail!("This converter cannot decode MRS")
    }
}

pub struct ExternalConverter<'a> { pub executable: &'a Path }

impl Converter for ExternalConverter<'_> {
    fn convert(&self, behavior: &str, source: &Path, target: &Path, sink: &mut dyn Sink) -> Result<()> {
        self.transform(behavior,"text",source,target,sink)
    }
    fn decode(&self, behavior:&str, source:&Path,target:&Path,sink:&mut dyn Sink)->Result<()> {
        self.transform(behavior,"mrs",source,target,sink)
    }
}
impl ExternalConverter<'_> {
    fn transform(&self, behavior:&str, format:&str,source:&Path,target:&Path,sink:&mut dyn Sink)->Result<()> {
        ensure!(self.executable.is_absolute() && self.executable.is_file(), "Compiler must be an absolute executable path");
        let mut command = Command::new(self.executable);
        command.args(["convert-ruleset", behavior, format]).arg(source).arg(target);
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            command.creation_flags(0x08000000);
        }
        let result = command.output().context("External MRS converter failed to start")?;
        for bytes in [&result.stdout, &result.stderr] {
            for line in String::from_utf8_lossy(bytes).lines() { sink.emit(line)?; }
        }
        ensure!(result.status.success(), "MRS converter returned {}", result.status);
        Ok(())
    }
}

fn write_rules<W: Write, T: std::fmt::Display>(stream: W, values: impl IntoIterator<Item=T>) -> Result<()> {
    let mut out = BufWriter::new(stream);
    for value in values { writeln!(out, "{value}")?; }
    out.flush()?;
    Ok(())
}

/// Compile the complete set into a private, caller-owned staging directory.
/// The returned temporary directory owns all candidate files; dropping it
/// removes them. The publication transaction is a separate responsibility.
pub fn compile(groups: &Groups, workspace: &Path, converter: &impl Converter, sink: &mut impl Sink) -> Result<tempfile::TempDir> {
    groups.validate()?;
    fs::create_dir_all(workspace)?;
    let stage = tempfile::Builder::new().prefix("compile-").tempdir_in(workspace)?;
    let temp = tempfile::Builder::new().prefix("inputs-").tempdir_in(workspace)?;
    for (index, relative) in OUTPUTS.iter().enumerate() {
        let target = stage.path().join(relative);
        fs::create_dir_all(target.parent().unwrap())?;
        let input: PathBuf = temp.path().join(format!("{index}.txt"));
        let behavior = if index == 3 {
            let mut rules: Vec<_> = groups.ips.iter().copied().collect();
            rules.sort_unstable();
            write_rules(fs::File::create(&input)?, rules)?;
            "ipcidr"
        } else {
            let mut rules: Vec<_> = groups.domains[index].iter().map(String::as_str).collect();
            rules.sort_unstable();
            write_rules(fs::File::create(&input)?, rules)?;
            "domain"
        };
        converter.convert(behavior, &input, &target, sink)?;
        ensure!(target.is_file() && target.metadata()?.len() >= 8, "Missing MRS output: {relative}");
        sink.emit(&format!("MERGED {relative} ({} bytes)", target.metadata()?.len()))?;
    }
    Ok(stage)
}

#[cfg(test)]
mod tests {
    use super::*;
    struct Silent;
    impl Sink for Silent { fn emit(&mut self, _: &str) -> Result<()> { Ok(()) } }
    struct Mock { fail: bool }
    impl Converter for Mock {
        fn convert(&self, behavior: &str, input: &Path, target: &Path, _: &mut dyn Sink) -> Result<()> {
            if self.fail && target.to_string_lossy().contains("privacy") { anyhow::bail!("mock failure"); }
            let data = fs::read_to_string(input)?;
            if behavior == "ipcidr" { assert_eq!(data, "1.1.1.1/32\n8.8.8.0/24\n"); }
            else { assert!(data.starts_with("+.a.example\n")); }
            fs::write(target, b"MOCK-MRS")?;
            Ok(())
        }
    }
    #[test]
    fn union_and_staged_failure_cleanup() -> Result<()> {
        let mut groups = Groups::default();
        for category in CATEGORIES {
            groups.add_domains(&format!("{category}-one"), ["z.example", "+.a.example"].into_iter().map(str::to_owned).collect())?;
            groups.add_domains(&format!("{category}-two"), ["z.example", category].into_iter().map(str::to_owned).collect())?;
        }
        assert_eq!(groups.domains("ads").unwrap().len(), 3);
        assert!(!groups.domains("ads").unwrap().contains("security"));
        groups.add_ips([Network::parse("8.8.8.0/24")?,Network::parse("1.1.1.1/32")?].into_iter().collect());
        let d = tempfile::tempdir()?;
        assert!(compile(&groups, d.path(), &Mock {fail:true}, &mut Silent).is_err());
        assert_eq!(fs::read_dir(d.path())?.count(), 0);
        let stage = compile(&groups, d.path(), &Mock {fail:false}, &mut Silent)?;
        for relative in OUTPUTS { assert_eq!(fs::read(stage.path().join(relative))?, b"MOCK-MRS"); }
        drop(stage);
        assert_eq!(fs::read_dir(d.path())?.count(), 0);
        Ok(())
    }
}
