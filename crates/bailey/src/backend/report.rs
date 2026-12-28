//! What a run enforced, what the host could not provide, and what its caller
//! should know about it.

use std::fmt;

use crate::backend::enforce::Exit;
use crate::strings::quoted as json_string;
use crate::workspace;

/// A restriction a host may be unable to enforce.
///
/// This is the closed list a caller of the embedding surface chooses from when
/// it allows a spawn to go on without one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Restriction {
    /// The filesystem grants, which Landlock enforces.
    LandlockFilesystem,
    /// The TCP ports a target may bind and connect to.
    LandlockNetwork,
    /// Keeping the target from abstract UNIX sockets and from signalling
    /// processes outside its confinement.
    LandlockScoping,
    /// Network protocols other than TCP, which Landlock does not cover.
    OtherProtocols,
    /// Denials and read-only paths beneath a grant that reaches them.
    BeneathGrant,
    /// Limits on memory, processes, processor time, files and address space.
    ResourceLimits,
    /// Trimming the bounding set to the capabilities kept, and locking the
    /// securebits that keep a program from regaining others.
    BoundingSet,
    /// The filter on system calls.
    Seccomp,
}

impl Restriction {
    pub(crate) const ALL: [Self; 8] = [
        Self::LandlockFilesystem,
        Self::LandlockNetwork,
        Self::LandlockScoping,
        Self::OtherProtocols,
        Self::BeneathGrant,
        Self::ResourceLimits,
        Self::BoundingSet,
        Self::Seccomp,
    ];
}

impl fmt::Display for Restriction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::LandlockFilesystem => "Landlock filesystem rules",
            Self::LandlockNetwork => "Landlock network rules",
            Self::LandlockScoping => "Landlock scoping",
            Self::OtherProtocols => "protocols other than TCP",
            Self::BeneathGrant => "denials and read-only paths beneath a grant",
            Self::ResourceLimits => "resource limits",
            Self::BoundingSet => "capability bounding set",
            Self::Seccomp => "seccomp filter",
        })
    }
}

/// What an [`Entry`] is about.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Layer {
    /// One of the restrictions that can degrade.
    Restriction(Restriction),
    /// Another part of the run, by the name its summary gives it.
    Named(String),
}

impl fmt::Display for Layer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Restriction(restriction) => restriction.fmt(f),
            Self::Named(name) => f.write_str(name),
        }
    }
}

/// One line of a [`RunReport`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Entry {
    /// The layer holds.
    Enforced(Layer),
    /// The host could not provide the layer, with the reason.
    ///
    /// A layer the user chose not to use is not a gap and is not listed: the
    /// report exists to surface what was taken away, not to restate what was
    /// asked for.
    Degraded(Layer, String),
    /// How a layer that holds is set up, for whoever asks.
    Detail(String),
    /// Something the caller should know.
    Note(String),
}

/// What a run enforced and what it could not.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RunReport {
    entries: Vec<Entry>,
    announce: bool,
    verbose: bool,
    pub(crate) workspace: Option<workspace::Outcome>,
}

impl RunReport {
    /// A report that also prints each note to standard error as it is made,
    /// for a run a person started. With `verbose`, its summary has the details
    /// too.
    pub(crate) fn announcing(verbose: bool) -> Self {
        Self {
            announce: true,
            verbose,
            ..Self::default()
        }
    }

    /// Every entry, in the order it was made.
    pub fn entries(&self) -> &[Entry] {
        &self.entries
    }

    /// Whether `restriction` was asked for and holds, for a target started
    /// through [`crate::embed`]. A run of the CLI names its layers instead.
    pub fn is_enforced(&self, restriction: Restriction) -> bool {
        self.entries
            .contains(&Entry::Enforced(Layer::Restriction(restriction)))
    }

    /// The restrictions that were asked for and do not hold, with the reasons.
    pub fn degraded(&self) -> impl Iterator<Item = (Restriction, &str)> {
        self.entries.iter().filter_map(|entry| match entry {
            Entry::Degraded(Layer::Restriction(restriction), reason) => {
                Some((*restriction, reason.as_str()))
            }
            _ => None,
        })
    }

    /// What the caller should know beside what was enforced.
    pub fn notes(&self) -> impl Iterator<Item = &str> {
        self.entries.iter().filter_map(|entry| match entry {
            Entry::Note(note) => Some(note.as_str()),
            _ => None,
        })
    }

    pub(crate) fn push(&mut self, entry: Entry) {
        self.entries.push(entry);
    }

    pub(crate) fn applied(&mut self, layer: &str) {
        self.push(Entry::Enforced(Layer::Named(layer.to_owned())));
    }

    pub(crate) fn skipped(&mut self, layer: &str, reason: &str) {
        self.push(Entry::Degraded(
            Layer::Named(layer.to_owned()),
            reason.to_owned(),
        ));
    }

    pub(crate) fn detail(&mut self, detail: String) {
        self.push(Entry::Detail(detail));
    }

    pub(crate) fn note(&mut self, note: impl Into<String>) {
        let note = note.into();
        if self.announce {
            tell!("bailey: {note}");
        }
        self.push(Entry::Note(note));
    }

    fn enforced_layers(&self) -> impl Iterator<Item = String> {
        self.entries.iter().filter_map(|entry| match entry {
            Entry::Enforced(layer) => Some(layer.to_string()),
            _ => None,
        })
    }

    fn details(&self) -> impl Iterator<Item = &str> {
        self.entries.iter().filter_map(|entry| match entry {
            Entry::Detail(detail) => Some(detail.as_str()),
            _ => None,
        })
    }

    pub(crate) fn degraded_layers(&self) -> impl Iterator<Item = (String, &str)> {
        self.entries.iter().filter_map(|entry| match entry {
            Entry::Degraded(layer, reason) => Some((layer.to_string(), reason.as_str())),
            _ => None,
        })
    }

    /// Print what the run enforced, without an exit status.
    pub(crate) fn print_established(&self) {
        let enforced: Vec<String> = self.enforced_layers().collect();
        tell!("bailey: enforced: {}", enforced.join(", "));
        for detail in self.details().filter(|_| self.verbose) {
            tell!("bailey:   {detail}");
        }
        for (layer, reason) in self.degraded_layers() {
            tell!("bailey: not enforced, {layer}: {reason}");
        }
    }

    /// Print the summary for a person.
    pub fn print(&self, exit: Exit) {
        self.print_established();
        if let Some(line) = exit.said() {
            tell!("{line}");
        }
    }

    /// Whether changes to a copy-on-write workspace were asked to be committed
    /// or kept, and that was not completed.
    pub(crate) fn unsettled(&self) -> bool {
        self.workspace
            .as_ref()
            .is_some_and(|outcome| !outcome.fulfilled)
    }

    /// Render the summary as JSON, for a caller that is not a person.
    pub fn to_json(&self, exit: Exit) -> String {
        let (status, status_from) = match exit {
            _ if exit.timed_out.is_some() => (exit.code, "bailey"),
            _ if exit.code == 0 && self.unsettled() => (1, "bailey"),
            _ => (exit.code, "target"),
        };
        let applied: Vec<String> = self
            .enforced_layers()
            .chain(self.details().map(str::to_owned))
            .map(|layer| json_string(&layer))
            .collect();
        let skipped: Vec<String> = self
            .degraded_layers()
            .map(|(layer, reason)| {
                format!(
                    "{{\"layer\":{},\"reason\":{}}}",
                    json_string(&layer),
                    json_string(reason)
                )
            })
            .collect();
        let signal = exit
            .signal
            .map_or_else(|| "null".to_owned(), |signal| signal.to_string());
        let workspace = self.workspace.as_ref().map_or_else(String::new, |outcome| {
            format!(
                ",\"kept\":{},\"workspace\":{}",
                outcome
                    .kept
                    .as_deref()
                    .map_or_else(|| "null".to_owned(), json_string),
                serde_json::to_string(outcome).unwrap_or_else(|_| "null".to_owned())
            )
        });
        format!(
            "{{\"applied\":[{}],\"skipped\":[{}],\"exit_code\":{},\"signal\":{signal},\"timed_out\":{},\"status\":{status},\"status_from\":\"{status_from}\"{workspace}}}",
            applied.join(","),
            skipped.join(","),
            exit.code,
            exit.timed_out.is_some()
        )
    }
}
