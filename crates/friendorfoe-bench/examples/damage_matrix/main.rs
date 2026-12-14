//! Run the paired, synthetic damage and legitimate-work regression suite.
mod suite;
fn main() {
    let report = suite::run();
    print!("{report}");
    if report != suite::PIN.replace("\r\n", "\n") {
        eprintln!("Results differ from behavior-bench/expected/impact.tsv");
        std::process::exit(1);
    }
}
