//! Signals as the protocol numbers them: GDB's own numbering
//! (`include/gdb/signals.def`), the same on every target. Stop replies
//! (`S`, `T`, `X`), `vCont`'s `C` and `S` actions, `QPassSignals` and
//! `QProgramSignals` carry these numbers; a target's own (Linux's
//! `SIGUSR1` is 10, GDB's 30) are the server's to translate.

/// The names by number; empty for a number GDB names none (0, the
/// unknown signal, the default).
const NAMES: [&str; 152] = [
    "",
    "SIGHUP",
    "SIGINT",
    "SIGQUIT",
    "SIGILL",
    "SIGTRAP",
    "SIGABRT",
    "SIGEMT",
    "SIGFPE",
    "SIGKILL",
    "SIGBUS",
    "SIGSEGV",
    "SIGSYS",
    "SIGPIPE",
    "SIGALRM",
    "SIGTERM",
    "SIGURG",
    "SIGSTOP",
    "SIGTSTP",
    "SIGCONT",
    "SIGCHLD",
    "SIGTTIN",
    "SIGTTOU",
    "SIGIO",
    "SIGXCPU",
    "SIGXFSZ",
    "SIGVTALRM",
    "SIGPROF",
    "SIGWINCH",
    "SIGLOST",
    "SIGUSR1",
    "SIGUSR2",
    "SIGPWR",
    "SIGPOLL",
    "SIGWIND",
    "SIGPHONE",
    "SIGWAITING",
    "SIGLWP",
    "SIGDANGER",
    "SIGGRANT",
    "SIGRETRACT",
    "SIGMSG",
    "SIGSOUND",
    "SIGSAK",
    "SIGPRIO",
    "SIG33",
    "SIG34",
    "SIG35",
    "SIG36",
    "SIG37",
    "SIG38",
    "SIG39",
    "SIG40",
    "SIG41",
    "SIG42",
    "SIG43",
    "SIG44",
    "SIG45",
    "SIG46",
    "SIG47",
    "SIG48",
    "SIG49",
    "SIG50",
    "SIG51",
    "SIG52",
    "SIG53",
    "SIG54",
    "SIG55",
    "SIG56",
    "SIG57",
    "SIG58",
    "SIG59",
    "SIG60",
    "SIG61",
    "SIG62",
    "SIG63",
    "SIGCANCEL",
    "SIG32",
    "SIG64",
    "SIG65",
    "SIG66",
    "SIG67",
    "SIG68",
    "SIG69",
    "SIG70",
    "SIG71",
    "SIG72",
    "SIG73",
    "SIG74",
    "SIG75",
    "SIG76",
    "SIG77",
    "SIG78",
    "SIG79",
    "SIG80",
    "SIG81",
    "SIG82",
    "SIG83",
    "SIG84",
    "SIG85",
    "SIG86",
    "SIG87",
    "SIG88",
    "SIG89",
    "SIG90",
    "SIG91",
    "SIG92",
    "SIG93",
    "SIG94",
    "SIG95",
    "SIG96",
    "SIG97",
    "SIG98",
    "SIG99",
    "SIG100",
    "SIG101",
    "SIG102",
    "SIG103",
    "SIG104",
    "SIG105",
    "SIG106",
    "SIG107",
    "SIG108",
    "SIG109",
    "SIG110",
    "SIG111",
    "SIG112",
    "SIG113",
    "SIG114",
    "SIG115",
    "SIG116",
    "SIG117",
    "SIG118",
    "SIG119",
    "SIG120",
    "SIG121",
    "SIG122",
    "SIG123",
    "SIG124",
    "SIG125",
    "SIG126",
    "SIG127",
    "SIGINFO",
    "",
    "",
    "EXC_BAD_ACCESS",
    "EXC_BAD_INSTRUCTION",
    "EXC_ARITHMETIC",
    "EXC_EMULATION",
    "EXC_SOFTWARE",
    "EXC_BREAKPOINT",
    "SIGLIBRT",
];

/// A signal, by GDB's number.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Signal(pub u8);

impl Signal {
    /// No signal (`vCont;C00`, a stop without one).
    pub const NONE: Self = Self(0);
    /// `SIGINT`: an interrupt, as a server reports the interrupt byte.
    pub const INT: Self = Self(2);
    /// `SIGILL`.
    pub const ILL: Self = Self(4);
    /// `SIGTRAP`: a breakpoint, a watchpoint or a step.
    pub const TRAP: Self = Self(5);
    /// `SIGABRT`.
    pub const ABRT: Self = Self(6);
    /// `SIGFPE`.
    pub const FPE: Self = Self(8);
    /// `SIGKILL`.
    pub const KILL: Self = Self(9);
    /// `SIGBUS`.
    pub const BUS: Self = Self(10);
    /// `SIGSEGV`.
    pub const SEGV: Self = Self(11);
    /// `SIGPIPE`.
    pub const PIPE: Self = Self(13);
    /// `SIGALRM`.
    pub const ALRM: Self = Self(14);
    /// `SIGTERM`.
    pub const TERM: Self = Self(15);
    /// `SIGSTOP`.
    pub const STOP: Self = Self(17);
    /// `SIGCHLD`.
    pub const CHLD: Self = Self(20);
    /// `SIGUSR1`.
    pub const USR1: Self = Self(30);
    /// `SIGUSR2`.
    pub const USR2: Self = Self(31);

    /// Its name (`SIGSEGV`), or `None` for a number GDB names none: 0,
    /// the unknown and default signals (143, 144), and past the table.
    pub fn name(self) -> Option<&'static str> {
        NAMES
            .get(usize::from(self.0))
            .copied()
            .filter(|name| !name.is_empty())
    }

    /// The signal named `name` (`SIGSEGV`; case as GDB writes it).
    pub fn named(name: &str) -> Option<Self> {
        if name.is_empty() {
            return None;
        }
        let at = NAMES.iter().position(|known| *known == name)?;
        u8::try_from(at).ok().map(Self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_follow_gdbs_numbering_not_a_targets() {
        assert_eq!(Signal::USR1.name(), Some("SIGUSR1"));
        assert_eq!(
            Signal(0x1e),
            Signal::USR1,
            "gdbserver's T1e for Linux's SIGUSR1 (10)"
        );
        assert_eq!(Signal::named("SIGSEGV"), Some(Signal::SEGV));
        assert_eq!(Signal(45).name(), Some("SIG33"));
        assert_eq!(Signal(77).name(), Some("SIG32"));
        assert_eq!(Signal(145).name(), Some("EXC_BAD_ACCESS"));
        assert_eq!(Signal::named("SIGLIBRT"), Some(Signal(151)));
        for unnamed in [0, 143, 144, 152, 255] {
            assert_eq!(Signal(unnamed).name(), None, "{unnamed}");
        }
        assert_eq!(Signal::named(""), None);
        assert_eq!(Signal::named("SIGNOPE"), None);
    }
}
