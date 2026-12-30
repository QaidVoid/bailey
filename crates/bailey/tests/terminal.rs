//! The terminal of an interactive run, driven as a user does: a shell of theirs
//! on a terminal, and bailey started from it.
#![cfg(target_os = "linux")]

mod common;
#[path = "common/terminal.rs"]
mod terminal;

use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::time::{Duration, Instant};

use terminal::Terminal;

/// What the user's shell prints when it waits for a command.
const PROMPT: &str = "user> ";

/// An interactive shell for bailey to run.
const INSIDE: &str = "--quiet /usr/bin/bash --norc --noprofile --noediting -i";

struct User {
    dir: tempfile::TempDir,
}

impl User {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        for name in ["home", "home/proj", "bin", "run"] {
            fs::create_dir(dir.path().join(name)).unwrap();
        }
        let bailey = env!("CARGO_BIN_EXE_bailey");
        std::os::unix::fs::symlink(bailey, dir.path().join("bin/bailey")).unwrap();
        Self { dir }
    }

    fn project(&self, name: &str) -> PathBuf {
        self.dir.path().join("home/proj").join(name)
    }

    /// Whether the run comes to write the file called `name` in time.
    fn has_file(&self, name: &str) -> bool {
        let started = Instant::now();
        while started.elapsed() < Duration::from_secs(15) {
            if self.project(name).exists() {
                return true;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        false
    }

    /// `program` as the user starts it in their project.
    fn command(&self, program: &str) -> Command {
        let dir = self.dir.path();
        let mut command = Command::new(program);
        command
            .current_dir(self.project(""))
            .env_clear()
            .env(
                "PATH",
                format!("{}:/usr/bin:/bin", dir.join("bin").display()),
            )
            .env("HOME", dir.join("home"))
            .env("XDG_RUNTIME_DIR", dir.join("run"))
            .env("TMUX_TMPDIR", dir.join("run"))
            .env("SHELL", "/bin/sh")
            .env("TERM", "xterm")
            .env("PS1", PROMPT);
        command
    }

    /// The user's own shell.
    fn shell(&self) -> Terminal {
        let mut command = self.command("bash");
        command.args(["--norc", "--noprofile", "--noediting", "-i"]);
        let mut terminal = Terminal::start(command);
        terminal.expect(PROMPT);
        terminal
    }

    /// Run `script` in a sandbox that has the project, on a terminal.
    fn run(&self, flags: &[&str], script: &str) -> (Option<i32>, String) {
        let mut command = self.command("bailey");
        command.args(["run", "--allow-read", ".", "--allow-write", "."]);
        command.args(flags).args(["/bin/sh", "-c", script]);
        Terminal::start(command).finish()
    }
}

/// Whether a run gets a terminal of its own here, recording a skip where it does
/// not.
fn terminals() -> bool {
    let available = bailey::backend::isolation::available();
    if !available {
        common::skip("isolation unavailable on this host");
    }
    available
}

fn installed(program: &str) -> bool {
    let found = PathBuf::from("/usr/bin").join(program).exists();
    if !found {
        common::skip(&format!("{program} is not installed"));
    }
    found
}

#[test]
fn a_run_has_a_terminal_of_its_own() {
    if !terminals() {
        return;
    }
    let user = User::new();
    let script =
        "tty; ls -1 /dev/pts; tty </dev/tty; test -t 0 && test -t 1 && test -t 2 && echo all";
    let (code, said) = user.run(&[], script);
    assert_eq!(code, Some(0), "{said}");
    assert!(said.contains("/dev/pts/0\r\n0\r\nptmx\r\n/dev/"), "{said}");
    assert!(said.contains("all\r\n"), "{said}");
    assert!(said.contains("private terminal"), "{said}");
}

#[test]
fn the_users_terminal_is_passed_on_request() {
    if !terminals() {
        return;
    }
    let user = User::new();
    let mut shell = user.shell();
    let own = shell.step("tty\n", PROMPT);
    let own = own
        .lines()
        .find(|line| line.starts_with("/dev/pts/"))
        .unwrap();
    let said = shell.step("bailey run --no-terminal /bin/sh -c tty\n", PROMPT);
    assert!(said.contains(&format!("\n{own}")), "{said}");
    assert!(
        said.contains("private terminal: the target has yours"),
        "{said}"
    );
}

#[test]
fn programs_open_terminals_without_a_grant() {
    if !terminals() || !installed("script") {
        return;
    }
    let user = User::new();
    let (code, said) = user.run(&["--quiet"], "script -qec tty /dev/null; ls /dev/pts");
    assert_eq!(code, Some(0), "{said}");
    assert!(said.contains("/dev/pts/1\r\n"), "{said}");
}

#[test]
fn a_key_interrupts_the_program_and_not_the_shell() {
    if !terminals() {
        return;
    }
    let user = User::new();
    let mut shell = user.shell();
    shell.step(&format!("bailey run {INSIDE}\n"), "$ ");
    shell.step("sh -c 'echo started; exec sleep 60'\n", "started\r\n");
    let after = shell.step("\x03", "$ ");
    assert!(after.contains("^C"), "{after}");
    let status = shell.step("echo status $?\n", "$ ");
    assert!(status.contains("status 130"), "{status}");
    shell.step("exit\n", PROMPT);
    let modes = shell.step("stty -a\n", PROMPT);
    assert!(
        modes.contains(" icanon") && modes.contains(" echo "),
        "{modes}"
    );
}

#[test]
fn a_run_is_suspended_and_continued() {
    if !terminals() {
        return;
    }
    let user = User::new();
    let mut shell = user.shell();
    let script = "stty -echo; echo ready; while read line; do echo \"[$line]\"; done";
    shell.step(
        &format!("bailey run --quiet /bin/sh -c '{script}'\n"),
        "ready\r\n",
    );
    shell.step("one\n", "[one]\r\n");
    for _ in 0..3 {
        let stopped = shell.step("\x1a", PROMPT);
        assert!(stopped.contains("Stopped"), "{stopped}");
        let between = shell.step("echo mine; stty -a\n", PROMPT);
        assert!(
            between.contains("mine\r\n") && between.contains(" icanon"),
            "{between}"
        );
        shell.step("fg\n", "bailey run");
        shell.step("two\n", "[two]\r\n");
    }
    shell.step("\x1a", PROMPT);
    shell.step("bg\n", PROMPT);
    let stopped = shell.step("sleep 1; jobs\n", "Stopped");
    assert!(!stopped.contains("[two]"), "{stopped}");
    shell.expect(PROMPT);
    shell.step("fg\n", "bailey run");
    shell.step("three\n", "[three]\r\n");
    shell.step("\x04", PROMPT);
}

#[test]
fn a_new_size_reaches_the_program() {
    if !terminals() {
        return;
    }
    let user = User::new();
    let mut shell = user.shell();
    shell.resize(30, 90);
    let script = "trap \"stty size\" WINCH; stty size; while :; do sleep 0.05; done";
    shell.step(
        &format!("bailey run --quiet /bin/sh -c '{script}'\n"),
        "30 90\r\n",
    );
    shell.seen.clear();
    shell.resize(40, 100);
    shell.expect("40 100\r\n");
    shell.step("\x03", PROMPT);
    let script = "trap \"echo resized\" WINCH; echo up >&2; while :; do sleep 0.05; done";
    shell.step(
        &format!("bailey run --quiet /bin/sh -c '{script}' | cat\n"),
        "up\r",
    );
    shell.resize(41, 101);
    shell.expect("resized");
    shell.step("\x03", PROMPT);
}

#[test]
fn a_failed_start_leaves_the_terminal_as_it_was() {
    if !terminals() {
        return;
    }
    let user = User::new();
    fs::write(user.project("broken"), "#!/missing\n").unwrap();
    let mut shell = user.shell();
    shell.step("chmod +x broken; before=$(stty -g)\n", PROMPT);
    for program in ["./broken", "./missing"] {
        let said = shell.step(&format!("bailey run {program}\n"), PROMPT);
        assert!(said.contains("bailey: "), "{said}");
        assert!(!said.replace("\r\n", "").contains('\n'), "{said}");
        let same = shell.step("test \"$before\" = \"$(stty -g)\" && echo same\n", PROMPT);
        assert!(same.contains("\nsame\r\n"), "{same}");
    }
}

#[test]
fn everything_printed_before_the_end_arrives() {
    if !terminals() {
        return;
    }
    let user = User::new();
    let script = "head -c 1000000 /dev/zero | tr '\\0' x; echo; echo last";
    let (code, said) = user.run(&["--quiet"], script);
    assert_eq!(code, Some(0));
    assert!(said.contains(&"x".repeat(1_000_000)));
    assert!(said.ends_with("last\r\n"));
}

#[test]
fn other_streams_are_passed_as_they_are() {
    if !terminals() {
        return;
    }
    let user = User::new();
    let mut shell = user.shell();
    let script = "tty; printf a; test -t 1 || echo b; echo asked >&2; read x; echo \"$x\"";
    shell.step(
        &format!("bailey run --quiet /bin/sh -c '{script}' > out\n"),
        "asked\r\n",
    );
    shell.step("typed\n", PROMPT);
    let written = fs::read_to_string(user.project("out")).unwrap();
    assert_eq!(written, "/dev/pts/0\nab\ntyped\n");
}

/// A server that never reads leaves the keys to the shell it was started from.
#[test]
fn a_run_in_another_session_takes_no_keys() {
    if !terminals() || !installed("setsid") {
        return;
    }
    let user = User::new();
    let mut shell = user.shell();
    let script = "echo up; exec sleep 4";
    shell.step(
        &format!("setsid -f bailey run --quiet /bin/sh -c '{script}' 2>&1 >log; sleep 0.5\n"),
        PROMPT,
    );
    for number in 0..10 {
        let said = shell.step(&format!("echo $(({number} + 100))\n"), PROMPT);
        assert!(said.contains(&format!("\n10{number}\r\n")), "{said}");
    }
    assert_eq!(fs::read_to_string(user.project("log")).unwrap(), "up\n");
}

/// The shell reads its lines in modes of its own, which are not for the program.
#[test]
fn a_run_from_the_background_has_the_modes_of_a_program() {
    if !terminals() {
        return;
    }
    let user = User::new();
    let mut command = user.command("bash");
    command
        .args(["--norc", "--noprofile", "-i"])
        .env("TERM", "dumb");
    let mut shell = Terminal::start(command);
    shell.expect(PROMPT);
    let script = "sleep 0.5; read x; echo \"got $x\"";
    shell.step(
        &format!("bailey run --quiet /bin/sh -c '{script}' &\n"),
        PROMPT,
    );
    shell.step("sleep 1\n", PROMPT);
    shell.step("fg\n", "bailey run");
    shell.step("hi\r", "got hi\r\n");
    shell.expect(PROMPT);
}

/// A wait for input is no attempt to read it, which is all the kernel acts on.
#[test]
fn a_program_that_waits_for_input_has_it_after_the_background() {
    if !terminals() || !installed("python3") {
        return;
    }
    let user = User::new();
    let mut shell = user.shell();
    let wait = "import select, sys\nprint(\"up\", flush=True)\nwhile True:\n  \
                select.select([sys.stdin], [], [])\n  print(\"got\", sys.stdin.readline())";
    fs::write(user.project("wait.py"), wait).unwrap();
    let run = "bailey run --quiet --allow-read . /usr/bin/python3 wait.py";
    shell.step(&format!("{run} &\n"), "up\r");
    shell.step("fg\n", "bailey run");
    shell.step("one\n", "got one");
    shell.step("\x1a", PROMPT);
    shell.step("bg\n", PROMPT);
    shell.step("fg\n", "bailey run");
    shell.step("two\n", "got two");
    shell.step("\x03", PROMPT);
}

/// Nobody can bring a run to the front once the shell that had it is gone.
#[test]
fn a_run_that_nobody_can_continue_does_not_wait_for_input() {
    if !terminals() {
        return;
    }
    let user = User::new();
    let mut shell = user.shell();
    let script = "sleep 1; read x </dev/tty; echo \"over $?\" > over";
    shell.step("bash --norc --noprofile --noediting -i\n", PROMPT);
    shell.step(
        &format!("bailey run --quiet --allow-write . /bin/sh -c '{script}' & disown\n"),
        PROMPT,
    );
    shell.step("exit\n", PROMPT);
    assert!(user.has_file("over"));
}

#[test]
fn a_program_is_told_that_the_window_was_closed() {
    if !terminals() {
        return;
    }
    let user = User::new();
    let script = "trap \"\" HUP; echo ready; cat; echo over > over";
    let mut command = user.command("bash");
    let line = format!("trap '' HUP; exec bailey run --allow-write . /bin/sh -c '{script}'");
    command.args(["-c", &line]);
    let mut terminal = Terminal::start(command);
    terminal.expect("ready\r\n");
    terminal.step("typed\n", "typed\r\ntyped\r\n");
    let mut child = terminal.close();
    assert!(user.has_file("over"));
    child.wait().unwrap();
}

#[test]
fn a_terminal_that_is_only_written_to_is_printed_to() {
    if !terminals() || !installed("setsid") {
        return;
    }
    let user = User::new();
    let mut shell = user.shell();
    let script = "tty <&1; read x; echo \"over $?\"";
    let said = shell.step(
        &format!(
            "at=$(tty); setsid -w bailey run --quiet /bin/sh -c '{script}' </dev/null >$at 2>&1\n"
        ),
        PROMPT,
    );
    assert!(said.contains("over 1\r"), "{said}");
}

#[test]
fn a_run_that_can_never_read_goes_on_without_an_answer() {
    if !terminals() || !installed("setsid") {
        return;
    }
    let user = User::new();
    let mut shell = user.shell();
    let script = "stty raw opost </dev/tty; read x </dev/tty; echo \"one $?\"; read x </dev/tty; echo \"two $?\"";
    let said = shell.step(
        &format!(
            "at=$(tty); setsid -w bailey run --quiet /bin/sh -c '{script}' </dev/null >$at 2>&1\n"
        ),
        PROMPT,
    );
    assert!(said.contains("one 1\r"), "{said}");
    assert!(said.contains("two 1\r"), "{said}");
}

#[test]
fn a_run_with_other_input_leaves_the_terminal_to_a_script() {
    if !terminals() {
        return;
    }
    let user = User::new();
    let script = "bailey run --quiet /bin/sh -c 'echo serving; exec sleep 60' &\n\
                  sleep 1; echo 'continue?'; read x; echo \"got $x\"; kill $!; wait $!\n\
                  bailey run --quiet /bin/sh -c 'sleep 1' & bailey run --quiet /bin/sh -c 'sleep 2'\n\
                  wait; stty -a\n";
    fs::write(user.project("script"), script).unwrap();
    let mut shell = user.shell();
    shell.step("sh script\n", "continue?\r");
    let said = shell.step("yes\n", PROMPT);
    assert!(said.contains("got yes\r"), "{said}");
    assert!(said.contains(" icanon"), "{said}");
    assert!(said.contains(" echo "), "{said}");
}

#[test]
fn a_substituted_run_can_ask() {
    if !terminals() {
        return;
    }
    let user = User::new();
    let mut shell = user.shell();
    let ask = "echo ready >&2; read x; echo \"got $x\"";
    shell.step(
        &format!("x=$(bailey run --quiet /bin/sh -c '{ask}'); echo \"has $x\"\n"),
        "ready\r",
    );
    let said = shell.step("this\n", PROMPT);
    assert!(said.contains("has got this\r"), "{said}");
}

#[test]
fn an_interrupt_ends_the_script_around_a_run() {
    if !terminals() || !installed("dash") {
        return;
    }
    let user = User::new();
    let script = "bailey run --quiet /bin/sh -c 'echo ready; exec sleep 60'; echo next\n";
    fs::write(user.project("script"), script).unwrap();
    let mut shell = user.shell();
    shell.step("dash script\n", "ready\r");
    shell.step("\x03", PROMPT);
    let said = shell.seen.clone() + &shell.step("echo \"status $?\"\n", PROMPT);
    assert!(!said.contains("next"), "{said}");
    assert!(said.contains("status 130\r"), "{said}");
}

#[test]
fn a_run_without_a_stream_on_it_does_not_get_the_users_terminal() {
    if !terminals() {
        return;
    }
    let user = User::new();
    let mut shell = user.shell();
    let ask = "ls /dev/pts; echo ready >/dev/tty; read x </dev/tty; echo \"got $x\"";
    let run = format!("bailey run --quiet /bin/sh -c '{ask}' </dev/null 2>&1 | cat\n");
    let said = shell.step(&run, "ready\r") + &shell.step("this\n", PROMPT);
    assert!(said.contains("0\r\nptmx"), "{said}");
    assert!(said.contains("got this"), "{said}");
    shell.step(
        "bailey run --quiet /bin/sh -c 'exec sleep 60' </dev/null >log 2>&1\n",
        "\n",
    );
    std::thread::sleep(Duration::from_millis(500));
    shell.step("\x1a", PROMPT);
    shell.step("fg\n", "bailey run");
    shell.seen.clear();
    shell.insist("\x03", PROMPT);
}

#[test]
fn a_stream_on_another_terminal_is_passed_as_it_is() {
    if !terminals() {
        return;
    }
    let user = User::new();
    let mut other = user.shell();
    let name = other.step("tty\n", PROMPT);
    let name = name
        .lines()
        .find(|line| line.starts_with("/dev/pts/"))
        .unwrap();
    let mut shell = user.shell();
    let script = "echo here; echo there >&2";
    let said = shell.step(
        &format!("bailey run --quiet /bin/sh -c '{script}' 2>{name}\n"),
        PROMPT,
    );
    assert!(
        said.contains("\nhere\r\n") && !said.contains("\nthere"),
        "{said}"
    );
    other.expect("there\r\n");
}

/// What another program in a pipeline is typed is not for the run, which gets
/// the terminal once it asks.
#[test]
fn a_pipeline_shares_the_terminal() {
    if !terminals() {
        return;
    }
    let user = User::new();
    let mut shell = user.shell();
    let pager = "(cat >/dev/null; echo shown; read key </dev/tty; echo \"got $key\")";
    shell.step(
        &format!("bailey run --quiet /bin/sh -c 'echo text; exec sleep 0.3' | {pager}\n"),
        "shown\r\n",
    );
    shell.step("k\n", "got k\r\n");
    shell.expect(PROMPT);

    let asking = "echo ready >/dev/tty; read x </dev/tty; echo \"asked for $x\"";
    shell.step(
        &format!("bailey run --quiet /bin/sh -c '{asking}' | cat\n"),
        "ready\r",
    );
    shell.step("this\n", "asked for this\r\n");
    shell.expect(PROMPT);

    shell.step(
        "bailey run --quiet /bin/sh -c 'echo waits >&2; exec sleep 60' | cat; echo over\n",
        "waits\r",
    );
    shell.step("\x03", PROMPT);
    let modes = shell.step("stty -a\n", PROMPT);
    assert!(modes.contains(" icanon"), "{modes}");
}

/// What the user types after a session is for their shell, whatever the session
/// left running.
#[test]
fn a_process_left_behind_reads_nothing_of_the_user() {
    if !common::environments() {
        return;
    }
    let user = User::new();
    let mut shell = user.shell();
    shell.step("bailey env create work\n", PROMPT);
    let left = "(trap \"\" HUP INT TTIN; while :; do cat; sleep 0.05; done >> read) & sleep 0.3";
    let said = shell.step(
        &format!("bailey env enter --quiet -- /bin/sh -c 'tty; {left}'\n"),
        PROMPT,
    );
    assert!(said.contains("/dev/pts/"), "{said}");
    for _ in 0..5 {
        let said = shell.step("echo for my shell\n", PROMPT);
        assert!(said.contains("\nfor my shell\r\n"), "{said}");
    }
    let read = shell.step(
        "bailey env enter --quiet -- cat read < /dev/null | cat\n",
        PROMPT,
    );
    assert!(!read.contains("for my"), "{read}");
    shell.step("bailey env stop work\n", PROMPT);
    let gone = shell.step("bailey env remove --force work\n", PROMPT);
    assert!(gone.contains("removed `work`"), "{gone}");
}

/// A shell names the job it resumes before that has the terminal, so a ^C typed
/// then may be lost.
#[test]
fn a_session_has_job_control() {
    if !common::environments() {
        return;
    }
    let user = User::new();
    let mut shell = user.shell();
    shell.step("bailey env create work\n", PROMPT);
    shell.step(
        "bailey env enter --quiet -- bash --norc --noprofile --noediting\n",
        "$ ",
    );
    shell.step("sh -c 'echo started; exec sleep 60'\n", "started\r\n");
    let stopped = shell.step("\x1a", "$ ");
    assert!(stopped.contains("Stopped"), "{stopped}");
    shell.step("fg\n", "sleep 60'\r\n");
    shell.insist("\x03", "$ ");
    let suspended = shell.step("suspend\n", PROMPT);
    assert!(suspended.contains("Stopped"), "{suspended}");
    shell.step("fg\n", "$ ");
    shell.step("exit\n", PROMPT);
    shell.step("bailey env remove --force work\n", PROMPT);
}

#[test]
fn a_password_is_not_shown() {
    if !terminals() || !installed("python3") {
        return;
    }
    let user = User::new();
    let mut shell = user.shell();
    let ask = "import getpass; print(len(getpass.getpass()))";
    shell.step(
        &format!("bailey run --quiet /usr/bin/python3 -c '{ask}'\n"),
        "Password: ",
    );
    let said = shell.step("secret\n", PROMPT);
    assert!(said.contains("6\r\n") && !said.contains("secret"), "{said}");
}

#[test]
fn an_editor_draws_and_gives_the_terminal_back() {
    if !terminals() || !installed("vim") {
        return;
    }
    let user = User::new();
    let mut shell = user.shell();
    shell.resize(24, 80);
    shell.step("export TERM=vt100; before=$(stty -g)\n", PROMPT);
    let flags = "--quiet --allow-read . --allow-write .";
    shell.step(
        &format!("bailey run {flags} /usr/bin/vim -u NONE -n -c 'set ruler' note\n"),
        "0,0-1",
    );
    shell.step("ihello\x1b:w\r", "written");
    shell.step("oagain\x1b:wq\r", PROMPT);
    let note = fs::read_to_string(user.project("note")).unwrap();
    assert_eq!(note, "hello\nagain\n");
    let same = shell.step("test \"$before\" = \"$(stty -g)\" && echo same\n", PROMPT);
    assert!(same.contains("\nsame\r\n"), "{same}");
}

/// The multiplexer is only ever started by bailey, with a socket in the private
/// `/tmp`, so that no server of whoever runs this is in reach. It takes keys
/// that follow each other at once for pasted text unless it is told not to.
#[test]
fn a_multiplexer_has_a_shell_in_a_new_pane() {
    if !terminals() || !installed("tmux") {
        return;
    }
    let user = User::new();
    let mut command = user.command("bailey");
    let tmux = "exec tmux -S /tmp/socket -f /dev/null start \\; set -g assume-paste-time 0 \\; \
                new 'echo first $((6 * 7)); exec sh'";
    command.args(["run", "--quiet", "/bin/sh", "-c", tmux]);
    let mut terminal = Terminal::start(command);
    terminal.resize(24, 80);
    terminal.expect("first 42");
    terminal.step("\x02\"", "$ ");
    terminal.step("echo pane $((6 * 8))\n", "pane 48");
    terminal.step("exit\n", "first 42");
    terminal.send("exit\n");
    let (code, said) = terminal.finish();
    assert_eq!(code, Some(0), "{said}");
}

/// A large output may take little longer than without the relay. The bound is
/// generous, since a busy machine is no measure of either.
#[test]
fn a_large_output_is_not_held_up() {
    if !terminals() {
        return;
    }
    let user = User::new();
    user.run(&[], "true");
    let time = |flags: &[&str]| {
        let started = Instant::now();
        let script = "head -c 20000000 /dev/zero | tr '\\0' x";
        let (code, said) = user.run(&[flags, &["--quiet"]].concat(), script);
        assert_eq!(code, Some(0));
        assert!(said.ends_with(&"x".repeat(20_000_000)));
        started.elapsed()
    };
    let (direct, carried) = (time(&["--no-terminal"]), time(&[]));
    println!("{direct:?} without the relay, {carried:?} with it");
    assert!(
        carried < direct * 3 + Duration::from_secs(1),
        "{direct:?} {carried:?}"
    );
}
