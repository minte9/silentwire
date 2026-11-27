//! `silentwire-probe`: development tool that prints a SilentWire socket snapshot and
//! measures collection time. Used to validate FR-001 against `ss` and to measure
//! NFR-001/NFR-002. Not part of the packaged application.

#![forbid(unsafe_code)]

mod output;
mod stats;

use std::io::{self, Write};
use std::process::ExitCode;
use std::time::{Duration, Instant};

use silentwire_core::Collector;

const USAGE: &str = "\
Usage: silentwire-probe [--bench N | --help]

  (no arguments)  Print one snapshot of all TCP/UDP sockets.
  --bench N       Take 1 warm-up snapshot plus N measured snapshots (1..=10000)
                  and print duration statistics.
  --help          Show this help.

Exit status: 0 success, 1 the snapshot is incomplete (a socket table or the process
scan failed) or output failed, 2 invalid arguments.
";

const MAX_BENCH_RUNS: usize = 10_000;

/// What the user asked for.
#[derive(Debug, PartialEq, Eq)]
enum Command {
    Print,
    Bench(usize),
    Help,
}

fn parse_args<I: IntoIterator<Item = std::ffi::OsString>>(args: I) -> Result<Command, String> {
    let args = args
        .into_iter()
        .map(|arg| {
            arg.into_string()
                .map_err(|_| "arguments must be valid UTF-8".to_string())
        })
        .collect::<Result<Vec<String>, String>>()?;
    match args.as_slice() {
        [] => Ok(Command::Print),
        [flag] if flag == "--help" || flag == "-h" => Ok(Command::Help),
        [flag, count] if flag == "--bench" => match count.parse::<usize>() {
            Ok(n) if (1..=MAX_BENCH_RUNS).contains(&n) => Ok(Command::Bench(n)),
            _ => Err(format!(
                "--bench expects a number between 1 and {MAX_BENCH_RUNS}, got '{}'",
                output::sanitize_text(count)
            )),
        },
        _ => Err("unrecognised arguments".to_string()),
    }
}

fn millis(d: Duration) -> String {
    format!("{:.3} ms", d.as_secs_f64() * 1000.0)
}

fn bench(collector: &mut Collector, runs: usize) -> (String, bool) {
    let started = Instant::now();
    let warm_up = collector.snapshot();
    let cold = started.elapsed();
    let mut failed = warm_up.has_failures();

    let mut samples = Vec::with_capacity(runs);
    let mut last = warm_up;
    for _ in 0..runs {
        let started = Instant::now();
        let snapshot = collector.snapshot();
        // Measure before the previous snapshot is dropped.
        samples.push(started.elapsed());
        last = snapshot;
        failed |= last.has_failures();
    }

    let mut out = format!(
        "bench: 1 warm-up + {runs} measured snapshots\n\
         sockets in last snapshot: {}\n\
         cold (warm-up): {}\n",
        last.sockets.len(),
        millis(cold)
    );
    if let Some(s) = stats::summarize(&samples) {
        out.push_str(&format!(
            "min: {}  median: {}  p95: {}  max: {}\n",
            millis(s.min),
            millis(s.median),
            millis(s.p95),
            millis(s.max)
        ));
    }
    out.push_str(&output::render_sources(&last));
    (out, failed)
}

fn main() -> ExitCode {
    let command = match parse_args(std::env::args_os().skip(1)) {
        Ok(command) => command,
        Err(message) => {
            eprintln!("silentwire-probe: {message}\n\n{USAGE}");
            return ExitCode::from(2);
        }
    };

    let mut collector = Collector::new();
    let (text, failed) = match command {
        Command::Help => (USAGE.to_string(), false),
        Command::Print => {
            let snapshot = collector.snapshot();
            (output::render(&snapshot), snapshot.has_failures())
        }
        Command::Bench(runs) => bench(&mut collector, runs),
    };

    match io::stdout().lock().write_all(text.as_bytes()) {
        // A closed pipe (e.g. `| head`) is not an error for the user.
        Err(e) if e.kind() != io::ErrorKind::BrokenPipe => {
            eprintln!("silentwire-probe: cannot write output: {e}");
            ExitCode::from(1)
        }
        _ if failed => {
            eprintln!(
                "silentwire-probe: the snapshot is incomplete (socket table or process scan)"
            );
            ExitCode::from(1)
        }
        _ => ExitCode::SUCCESS,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(list: &[&str]) -> Vec<std::ffi::OsString> {
        list.iter().map(std::ffi::OsString::from).collect()
    }

    #[test]
    fn rejects_non_utf8_arguments() {
        use std::os::unix::ffi::OsStringExt;
        let bad = std::ffi::OsString::from_vec(vec![0xff, 0xfe]);
        assert!(parse_args(vec![bad]).is_err());
    }

    #[test]
    fn parses_valid_arguments() {
        assert_eq!(parse_args(args(&[])), Ok(Command::Print));
        assert_eq!(parse_args(args(&["--help"])), Ok(Command::Help));
        assert_eq!(parse_args(args(&["-h"])), Ok(Command::Help));
        assert_eq!(parse_args(args(&["--bench", "30"])), Ok(Command::Bench(30)));
        assert_eq!(
            parse_args(args(&["--bench", "10000"])),
            Ok(Command::Bench(10_000))
        );
    }

    #[test]
    fn rejects_invalid_arguments() {
        for bad in [
            &["--bench"][..],
            &["--bench", "0"],
            &["--bench", "10001"],
            &["--bench", "-1"],
            &["--bench", "x"],
            &["--bench", "3", "extra"],
            &["--verbose"],
        ] {
            assert!(parse_args(args(bad)).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn millis_formats_three_decimals() {
        assert_eq!(millis(Duration::from_micros(1500)), "1.500 ms");
    }
}
